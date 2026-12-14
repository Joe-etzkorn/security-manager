//! The decrypted payload: entries, address book and settings (`THREAT_MODEL.md` §9.4).
//!
//! The encoding is hand-written so secret values go straight from the decrypted buffer into
//! zeroizing allocations, with no intermediate copies. Layout: the preamble `WPL1`, a `u32`
//! record count, then records of `tag (u16) || len (u32) || value`, then zero bytes up to a
//! multiple of 4,096 bytes. Records and their nested fields use the same TLV encoding. Unknown
//! tags at any level are kept and written back byte for byte; their values are treated as
//! secret, since a newer version may store secrets in them.

use secrecy::{ExposeSecret, SecretBox, SecretSlice};
use zeroize::Zeroizing;

use crate::VaultError;
use crate::format::{MAX_PAYLOAD_LEN, Reader};

const PREAMBLE: &[u8; 4] = b"WPL1";
/// The padded plaintext length is a multiple of this.
pub const PADDING_BLOCK: usize = 4096;
/// Most top-level records.
pub const MAX_RECORDS: usize = 10_000;
/// Longest entry name, in bytes.
pub const MAX_NAME_LEN: usize = 256;
/// Longest secret, in bytes.
pub const MAX_SECRET_LEN: usize = 1024 * 1024;
/// Longest value of any other text field, in bytes (room for a Windows long path).
pub const MAX_TEXT_LEN: usize = 65_536;
/// Most `found_path` fields per entry.
pub const MAX_FOUND_PATHS: usize = 32;

const RECORD_ENTRY: u16 = 0x0001;
const RECORD_ADDRESS: u16 = 0x0002;
const RECORD_SETTINGS: u16 = 0x0003;

const ENTRY_ID: u16 = 0x01;
const ENTRY_NAME: u16 = 0x02;
const ENTRY_KIND: u16 = 0x03;
const ENTRY_SECRET: u16 = 0x04;
const ENTRY_SERVICE: u16 = 0x05;
const ENTRY_SCOPE: u16 = 0x06;
const ENTRY_EXPIRES_AT: u16 = 0x07;
const ENTRY_IP_RESTRICTED: u16 = 0x08;
const ENTRY_ROTATION_URL: u16 = 0x09;
const ENTRY_LAST_ROTATED: u16 = 0x0A;
const ENTRY_PRESENT_ON_PC: u16 = 0x0B;
const ENTRY_FOUND_PATH: u16 = 0x0C;
const ENTRY_CREATED_AT: u16 = 0x0D;
const ENTRY_UPDATED_AT: u16 = 0x0E;
const ENTRY_WITHDRAWAL_RIGHTS: u16 = 0x0F;

const ADDRESS_CHAIN: u16 = 0x01;
const ADDRESS_ADDRESS: u16 = 0x02;
const ADDRESS_LABEL: u16 = 0x03;

const SETTINGS_IDLE_LOCK_MINUTES: u16 = 0x01;

/// What kind of secret an entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// 1: an API key.
    ApiKey,
    /// 2: an access or session token.
    Token,
    /// 3: a password.
    Password,
    /// 4: an SSH private key.
    SshKey,
    /// 5: a seed phrase. Warden warns that a hardware wallet and an offline backup are safer.
    SeedPhrase,
    /// 6: another private key.
    PrivateKey,
    /// 7: a secure note.
    Note,
    /// 8: anything else.
    Other,
}

impl EntryKind {
    const fn to_byte(self) -> u8 {
        match self {
            Self::ApiKey => 1,
            Self::Token => 2,
            Self::Password => 3,
            Self::SshKey => 4,
            Self::SeedPhrase => 5,
            Self::PrivateKey => 6,
            Self::Note => 7,
            Self::Other => 8,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::ApiKey,
            2 => Self::Token,
            3 => Self::Password,
            4 => Self::SshKey,
            5 => Self::SeedPhrase,
            6 => Self::PrivateKey,
            7 => Self::Note,
            8 => Self::Other,
            _ => return None,
        })
    }
}

/// Whether an exchange API key can withdraw funds (T28).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WithdrawalRights {
    /// 0: not known.
    Unknown,
    /// 1: the key cannot withdraw.
    None,
    /// 2: the key can withdraw; Warden flags it.
    Yes,
}

impl WithdrawalRights {
    const fn to_byte(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::None => 1,
            Self::Yes => 2,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Unknown,
            1 => Self::None,
            2 => Self::Yes,
            _ => return None,
        })
    }
}

/// A field or record with a tag this version does not know, kept for rewriting.
#[derive(Debug, Clone)]
struct Unknown {
    tag: u16,
    value: SecretSlice<u8>,
}

/// One secret and its metadata (§9.4).
#[derive(Debug)]
pub struct Entry {
    id: [u8; 16],
    /// Display name, at most [`MAX_NAME_LEN`] bytes.
    pub name: String,
    /// Kind of secret.
    pub kind: EntryKind,
    secret: SecretSlice<u8>,
    /// Service the secret belongs to.
    pub service: Option<String>,
    /// Scope or permissions of the secret.
    pub scope: Option<String>,
    /// Expiry, Unix seconds.
    pub expires_at: Option<u64>,
    /// Whether the provider restricts the secret to IP addresses.
    pub ip_restricted: Option<bool>,
    /// Where to rotate the secret; must use `https`.
    pub rotation_url: Option<String>,
    /// Last rotation, Unix seconds.
    pub last_rotated: Option<u64>,
    /// Whether a plaintext copy was found on this PC (rotate it after an incident).
    pub present_on_pc: Option<bool>,
    /// Paths where the scanner found the plaintext, at most [`MAX_FOUND_PATHS`].
    pub found_paths: Vec<String>,
    /// Creation time, Unix seconds.
    pub created_at: Option<u64>,
    /// Last change, Unix seconds.
    pub updated_at: Option<u64>,
    /// Withdrawal rights of an exchange API key.
    pub withdrawal_rights: Option<WithdrawalRights>,
    unknown: Vec<Unknown>,
}

impl Entry {
    /// Creates an entry with a random ID.
    ///
    /// # Errors
    ///
    /// [`VaultError::LimitExceeded`] when the name or the secret is too long, and
    /// [`VaultError::RandomUnavailable`] when no ID can be generated.
    pub fn new(name: &str, kind: EntryKind, secret: &[u8]) -> Result<Self, VaultError> {
        check_len(name.len(), MAX_NAME_LEN, "entry name")?;
        check_len(secret.len(), MAX_SECRET_LEN, "entry secret")?;
        Ok(Self {
            id: crate::crypto::random_bytes()?,
            name: name.to_owned(),
            kind,
            secret: secret_copy(secret),
            service: None,
            scope: None,
            expires_at: None,
            ip_restricted: None,
            rotation_url: None,
            last_rotated: None,
            present_on_pc: None,
            found_paths: Vec::new(),
            created_at: None,
            updated_at: None,
            withdrawal_rights: None,
            unknown: Vec::new(),
        })
    }

    /// The entry's stable ID.
    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    /// The secret. Expose it only for one use (clipboard, child environment, reveal).
    #[must_use]
    pub const fn secret(&self) -> &SecretSlice<u8> {
        &self.secret
    }

    /// Replaces the secret; the old value is zeroized.
    ///
    /// # Errors
    ///
    /// [`VaultError::LimitExceeded`] when the secret is too long.
    pub fn set_secret(&mut self, secret: &[u8]) -> Result<(), VaultError> {
        check_len(secret.len(), MAX_SECRET_LEN, "entry secret")?;
        self.secret = secret_copy(secret);
        Ok(())
    }

    fn validate(&self) -> Result<(), VaultError> {
        check_len(self.name.len(), MAX_NAME_LEN, "entry name")?;
        check_len(
            self.secret.expose_secret().len(),
            MAX_SECRET_LEN,
            "entry secret",
        )?;
        for text in [&self.service, &self.scope, &self.rotation_url]
            .into_iter()
            .flatten()
            .chain(&self.found_paths)
        {
            check_len(text.len(), MAX_TEXT_LEN, "entry text field")?;
        }
        check_len(self.found_paths.len(), MAX_FOUND_PATHS, "found_path count")?;
        if self
            .rotation_url
            .as_deref()
            .is_some_and(|url| !is_https(url))
        {
            return Err(VaultError::MalformedPayload {
                reason: "rotation_url must use https",
            });
        }
        Ok(())
    }

    fn write(&self, sink: &mut dyn Sink) -> Result<(), VaultError> {
        put_field(sink, ENTRY_ID, &self.id)?;
        put_field(sink, ENTRY_NAME, self.name.as_bytes())?;
        put_field(sink, ENTRY_KIND, &[self.kind.to_byte()])?;
        put_field(sink, ENTRY_SECRET, self.secret.expose_secret())?;
        put_optional_text(sink, ENTRY_SERVICE, self.service.as_deref())?;
        put_optional_text(sink, ENTRY_SCOPE, self.scope.as_deref())?;
        put_optional_u64(sink, ENTRY_EXPIRES_AT, self.expires_at)?;
        put_optional_bool(sink, ENTRY_IP_RESTRICTED, self.ip_restricted)?;
        put_optional_text(sink, ENTRY_ROTATION_URL, self.rotation_url.as_deref())?;
        put_optional_u64(sink, ENTRY_LAST_ROTATED, self.last_rotated)?;
        put_optional_bool(sink, ENTRY_PRESENT_ON_PC, self.present_on_pc)?;
        for path in &self.found_paths {
            put_field(sink, ENTRY_FOUND_PATH, path.as_bytes())?;
        }
        put_optional_u64(sink, ENTRY_CREATED_AT, self.created_at)?;
        put_optional_u64(sink, ENTRY_UPDATED_AT, self.updated_at)?;
        if let Some(rights) = self.withdrawal_rights {
            put_field(sink, ENTRY_WITHDRAWAL_RIGHTS, &[rights.to_byte()])?;
        }
        write_unknown(sink, &self.unknown)
    }

    fn parse(value: &[u8]) -> Result<Self, VaultError> {
        let mut fields = Fields::new(value);
        let mut id = None;
        let mut name = None;
        let mut kind = None;
        let mut secret = None;
        let mut entry_fields = OptionalFields::default();
        let mut found_paths = Vec::new();
        let mut unknown = Vec::new();
        while let Some((tag, value)) = fields.next_field()? {
            match tag {
                ENTRY_ID => set_once(&mut id, fixed::<16>(value)?)?,
                ENTRY_NAME => set_once(&mut name, text(value, MAX_NAME_LEN)?)?,
                ENTRY_KIND => set_once(
                    &mut kind,
                    EntryKind::from_byte(single_byte(value)?).ok_or(bad("entry kind"))?,
                )?,
                ENTRY_SECRET => {
                    check_len(value.len(), MAX_SECRET_LEN, "entry secret")?;
                    set_once(&mut secret, secret_copy(value))?;
                }
                ENTRY_FOUND_PATH => {
                    check_len(found_paths.len() + 1, MAX_FOUND_PATHS, "found_path count")?;
                    found_paths.push(text(value, MAX_TEXT_LEN)?);
                }
                _ => entry_fields.parse(tag, value, &mut unknown)?,
            }
        }
        let entry = Self {
            id: id.ok_or(bad("entry without entry_id"))?,
            name: name.ok_or(bad("entry without name"))?,
            kind: kind.ok_or(bad("entry without kind"))?,
            secret: secret.ok_or(bad("entry without secret"))?,
            service: entry_fields.service,
            scope: entry_fields.scope,
            expires_at: entry_fields.expires_at,
            ip_restricted: entry_fields.ip_restricted,
            rotation_url: entry_fields.rotation_url,
            last_rotated: entry_fields.last_rotated,
            present_on_pc: entry_fields.present_on_pc,
            found_paths,
            created_at: entry_fields.created_at,
            updated_at: entry_fields.updated_at,
            withdrawal_rights: entry_fields.withdrawal_rights,
            unknown,
        };
        entry.validate()?;
        Ok(entry)
    }
}

/// The optional entry fields, collected while parsing.
#[derive(Default)]
struct OptionalFields {
    service: Option<String>,
    scope: Option<String>,
    expires_at: Option<u64>,
    ip_restricted: Option<bool>,
    rotation_url: Option<String>,
    last_rotated: Option<u64>,
    present_on_pc: Option<bool>,
    created_at: Option<u64>,
    updated_at: Option<u64>,
    withdrawal_rights: Option<WithdrawalRights>,
}

impl OptionalFields {
    fn parse(
        &mut self,
        tag: u16,
        value: &[u8],
        unknown: &mut Vec<Unknown>,
    ) -> Result<(), VaultError> {
        match tag {
            ENTRY_SERVICE => set_once(&mut self.service, text(value, MAX_TEXT_LEN)?),
            ENTRY_SCOPE => set_once(&mut self.scope, text(value, MAX_TEXT_LEN)?),
            ENTRY_EXPIRES_AT => set_once(&mut self.expires_at, u64_value(value)?),
            ENTRY_IP_RESTRICTED => set_once(&mut self.ip_restricted, bool_value(value)?),
            ENTRY_ROTATION_URL => set_once(&mut self.rotation_url, text(value, MAX_TEXT_LEN)?),
            ENTRY_LAST_ROTATED => set_once(&mut self.last_rotated, u64_value(value)?),
            ENTRY_PRESENT_ON_PC => set_once(&mut self.present_on_pc, bool_value(value)?),
            ENTRY_CREATED_AT => set_once(&mut self.created_at, u64_value(value)?),
            ENTRY_UPDATED_AT => set_once(&mut self.updated_at, u64_value(value)?),
            ENTRY_WITHDRAWAL_RIGHTS => set_once(
                &mut self.withdrawal_rights,
                WithdrawalRights::from_byte(single_byte(value)?).ok_or(bad("withdrawal_rights"))?,
            ),
            _ => push_unknown(unknown, tag, value),
        }
    }
}

/// A verified crypto address that M8 compares copied addresses with (T16, T28).
#[derive(Debug, Clone)]
pub struct AddressBookItem {
    /// Chain or network, such as `bitcoin` or `ethereum`.
    pub chain: String,
    /// The address.
    pub address: String,
    /// The user's label for it.
    pub label: String,
    unknown: Vec<Unknown>,
}

impl AddressBookItem {
    /// Creates an address-book item.
    #[must_use]
    pub const fn new(chain: String, address: String, label: String) -> Self {
        Self {
            chain,
            address,
            label,
            unknown: Vec::new(),
        }
    }
}

/// Vault settings stored inside the payload.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// Minutes of inactivity before the vault locks, 1 to 60; the agent uses 5 when unset.
    pub idle_lock_minutes: Option<u8>,
    unknown: Vec<Unknown>,
}

/// The decrypted contents of a vault.
#[derive(Debug, Default)]
pub struct Payload {
    /// Secrets and their metadata.
    pub entries: Vec<Entry>,
    /// Verified crypto addresses.
    pub address_book: Vec<AddressBookItem>,
    /// Vault settings, if any were saved.
    pub settings: Option<Settings>,
    unknown: Vec<Unknown>,
}

impl Payload {
    /// Encodes and pads the payload. The output buffer is sized exactly before it is filled,
    /// so it is never reallocated and no plaintext is left behind in freed memory.
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.validate()?;
        let mut counter = Counter::default();
        self.write(&mut counter)?;
        let padded_len = counter
            .0
            .div_ceil(PADDING_BLOCK)
            .max(1)
            .checked_mul(PADDING_BLOCK)
            .ok_or(limit("payload size"))?;
        check_len(padded_len, MAX_PAYLOAD_LEN, "payload size")?;
        let mut out = Zeroizing::new(Vec::new());
        out.try_reserve_exact(padded_len)
            .map_err(|_| VaultError::OutOfMemory)?;
        self.write(&mut *out)?;
        out.resize(padded_len, 0);
        Ok(out)
    }

    /// Parses a padded payload plaintext.
    pub(crate) fn decode(plaintext: &[u8]) -> Result<Self, VaultError> {
        if plaintext.is_empty()
            || !plaintext.len().is_multiple_of(PADDING_BLOCK)
            || plaintext.len() > MAX_PAYLOAD_LEN
        {
            return Err(bad("payload is not padded to 4096-byte blocks"));
        }
        let mut reader = Reader::new(plaintext);
        if reader.array::<4>().as_ref() != Some(PREAMBLE) {
            return Err(bad("payload preamble"));
        }
        let count = reader
            .u32()
            .and_then(|count| usize::try_from(count).ok())
            .ok_or(bad("record count"))?;
        check_len(count, MAX_RECORDS, "record count")?;
        let mut payload = Self::default();
        let mut entry_ids = std::collections::HashSet::new();
        for _ in 0..count {
            let (tag, value) = read_tlv(&mut reader)?;
            match tag {
                RECORD_ENTRY => {
                    let entry = Entry::parse(value)?;
                    if !entry_ids.insert(entry.id) {
                        return Err(bad("duplicate entry_id"));
                    }
                    payload.entries.push(entry);
                }
                RECORD_ADDRESS => payload.address_book.push(parse_address(value)?),
                RECORD_SETTINGS => set_once(&mut payload.settings, parse_settings(value)?)?,
                // Records repeat by design (one per entry), so unknown record types may too.
                _ => payload.unknown.push(Unknown {
                    tag,
                    value: secret_copy(value),
                }),
            }
        }
        if reader.remaining().iter().any(|byte| *byte != 0) {
            return Err(bad("non-zero padding"));
        }
        Ok(payload)
    }

    fn record_count(&self) -> usize {
        self.entries.len()
            + self.address_book.len()
            + usize::from(self.settings.is_some())
            + self.unknown.len()
    }

    fn validate(&self) -> Result<(), VaultError> {
        check_len(self.record_count(), MAX_RECORDS, "record count")?;
        let mut ids = std::collections::HashSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !ids.insert(entry.id) {
                return Err(bad("duplicate entry_id"));
            }
        }
        for item in &self.address_book {
            for value in [&item.chain, &item.address, &item.label] {
                check_len(value.len(), MAX_TEXT_LEN, "address book field")?;
            }
        }
        if let Some(settings) = &self.settings {
            validate_settings(settings)?;
        }
        Ok(())
    }

    fn write(&self, sink: &mut dyn Sink) -> Result<(), VaultError> {
        sink.put(PREAMBLE);
        sink.put(&len_u32(self.record_count())?.to_le_bytes());
        for entry in &self.entries {
            put_nested(sink, RECORD_ENTRY, |inner| entry.write(inner))?;
        }
        for item in &self.address_book {
            put_nested(sink, RECORD_ADDRESS, |inner| {
                put_field(inner, ADDRESS_CHAIN, item.chain.as_bytes())?;
                put_field(inner, ADDRESS_ADDRESS, item.address.as_bytes())?;
                put_field(inner, ADDRESS_LABEL, item.label.as_bytes())?;
                write_unknown(inner, &item.unknown)
            })?;
        }
        if let Some(settings) = &self.settings {
            put_nested(sink, RECORD_SETTINGS, |inner| {
                if let Some(minutes) = settings.idle_lock_minutes {
                    put_field(inner, SETTINGS_IDLE_LOCK_MINUTES, &[minutes])?;
                }
                write_unknown(inner, &settings.unknown)
            })?;
        }
        write_unknown(sink, &self.unknown)
    }
}

fn parse_address(value: &[u8]) -> Result<AddressBookItem, VaultError> {
    let mut fields = Fields::new(value);
    let (mut chain, mut address, mut label) = (None, None, None);
    let mut unknown = Vec::new();
    while let Some((tag, value)) = fields.next_field()? {
        let slot = match tag {
            ADDRESS_CHAIN => &mut chain,
            ADDRESS_ADDRESS => &mut address,
            ADDRESS_LABEL => &mut label,
            _ => {
                push_unknown(&mut unknown, tag, value)?;
                continue;
            }
        };
        set_once(slot, text(value, MAX_TEXT_LEN)?)?;
    }
    Ok(AddressBookItem {
        chain: chain.ok_or(bad("address without chain"))?,
        address: address.ok_or(bad("address without address"))?,
        label: label.unwrap_or_default(),
        unknown,
    })
}

fn parse_settings(value: &[u8]) -> Result<Settings, VaultError> {
    let mut fields = Fields::new(value);
    let mut settings = Settings::default();
    while let Some((tag, value)) = fields.next_field()? {
        match tag {
            SETTINGS_IDLE_LOCK_MINUTES => {
                set_once(&mut settings.idle_lock_minutes, single_byte(value)?)?;
            }
            _ => push_unknown(&mut settings.unknown, tag, value)?,
        }
    }
    validate_settings(&settings)?;
    Ok(settings)
}

fn validate_settings(settings: &Settings) -> Result<(), VaultError> {
    match settings.idle_lock_minutes {
        Some(minutes) if !(1..=60).contains(&minutes) => Err(bad("idle_lock_minutes")),
        _ => Ok(()),
    }
}

/// Destination of the encoder: a counter for the sizing pass, a buffer for the writing pass.
trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

#[derive(Default)]
struct Counter(usize);

impl Sink for Counter {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

fn put_field(sink: &mut dyn Sink, tag: u16, value: &[u8]) -> Result<(), VaultError> {
    sink.put(&tag.to_le_bytes());
    sink.put(&len_u32(value.len())?.to_le_bytes());
    sink.put(value);
    Ok(())
}

/// Writes a record whose value is a list of fields, measuring the value first.
fn put_nested(
    sink: &mut dyn Sink,
    tag: u16,
    write_fields: impl Fn(&mut dyn Sink) -> Result<(), VaultError>,
) -> Result<(), VaultError> {
    let mut counter = Counter::default();
    write_fields(&mut counter)?;
    sink.put(&tag.to_le_bytes());
    sink.put(&len_u32(counter.0)?.to_le_bytes());
    write_fields(sink)
}

fn put_optional_text(sink: &mut dyn Sink, tag: u16, value: Option<&str>) -> Result<(), VaultError> {
    value.map_or(Ok(()), |text| put_field(sink, tag, text.as_bytes()))
}

fn put_optional_u64(sink: &mut dyn Sink, tag: u16, value: Option<u64>) -> Result<(), VaultError> {
    value.map_or(Ok(()), |number| put_field(sink, tag, &number.to_le_bytes()))
}

fn put_optional_bool(sink: &mut dyn Sink, tag: u16, value: Option<bool>) -> Result<(), VaultError> {
    value.map_or(Ok(()), |flag| put_field(sink, tag, &[u8::from(flag)]))
}

fn write_unknown(sink: &mut dyn Sink, unknown: &[Unknown]) -> Result<(), VaultError> {
    for field in unknown {
        put_field(sink, field.tag, field.value.expose_secret())?;
    }
    Ok(())
}

/// Reads one `tag || len || value` record.
fn read_tlv<'a>(reader: &mut Reader<'a>) -> Result<(u16, &'a [u8]), VaultError> {
    let tag = reader.u16().ok_or(bad("truncated record"))?;
    let len = reader
        .u32()
        .and_then(|len| usize::try_from(len).ok())
        .ok_or(bad("truncated record"))?;
    let value = reader
        .take(len)
        .ok_or(bad("record longer than the payload"))?;
    Ok((tag, value))
}

/// Iterates over the fields inside a record value.
struct Fields<'a> {
    reader: Reader<'a>,
}

impl<'a> Fields<'a> {
    const fn new(value: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(value),
        }
    }

    fn next_field(&mut self) -> Result<Option<(u16, &'a [u8])>, VaultError> {
        if self.reader.is_empty() {
            return Ok(None);
        }
        read_tlv(&mut self.reader).map(Some)
    }
}

/// Keeps an unknown field of a record. Inside a record a tag may appear only once (§9.4).
fn push_unknown(unknown: &mut Vec<Unknown>, tag: u16, value: &[u8]) -> Result<(), VaultError> {
    if unknown.iter().any(|field| field.tag == tag) {
        return Err(bad("duplicate field"));
    }
    unknown.push(Unknown {
        tag,
        value: secret_copy(value),
    });
    Ok(())
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), VaultError> {
    if slot.is_some() {
        return Err(bad("duplicate field"));
    }
    *slot = Some(value);
    Ok(())
}

fn fixed<const N: usize>(value: &[u8]) -> Result<[u8; N], VaultError> {
    value
        .try_into()
        .map_err(|_| bad("field has the wrong length"))
}

fn single_byte(value: &[u8]) -> Result<u8, VaultError> {
    fixed::<1>(value).map(|[byte]| byte)
}

fn u64_value(value: &[u8]) -> Result<u64, VaultError> {
    fixed::<8>(value).map(u64::from_le_bytes)
}

fn bool_value(value: &[u8]) -> Result<bool, VaultError> {
    match single_byte(value)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(bad("boolean field")),
    }
}

fn text(value: &[u8], max_len: usize) -> Result<String, VaultError> {
    check_len(value.len(), max_len, "text field")?;
    String::from_utf8(value.to_vec()).map_err(|_| bad("text field is not UTF-8"))
}

fn is_https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
        && url.len() > 8
}

/// Copies a secret into an allocation of exactly its size, so converting it into a boxed
/// slice cannot reallocate and leave an unzeroized copy behind.
fn secret_copy(bytes: &[u8]) -> SecretSlice<u8> {
    let mut boxed = vec![0_u8; bytes.len()].into_boxed_slice();
    boxed.copy_from_slice(bytes);
    SecretBox::new(boxed)
}

fn len_u32(len: usize) -> Result<u32, VaultError> {
    u32::try_from(len).map_err(|_| limit("field length"))
}

fn check_len(len: usize, max: usize, what: &'static str) -> Result<(), VaultError> {
    if len > max {
        return Err(limit(what));
    }
    Ok(())
}

const fn bad(reason: &'static str) -> VaultError {
    VaultError::MalformedPayload { reason }
}

const fn limit(what: &'static str) -> VaultError {
    VaultError::LimitExceeded { what }
}
