//! The stored form of an entry: a canonical TLV encoding sealed with a MAC (`THREAT_MODEL.md`
//! §4.7 and §11.1).

use crate::integrity::{IntegrityKey, TAG_LEN};
use crate::ipc::{TlvReader, TlvWriter, UnknownTags};

use super::entry::MAX_SID_LEN;
use super::{
    Actor, Change, ChangeId, Entry, JournalError, MAX_DISPLAY_LEN, MAX_TARGET_LEN,
    STATE_DIGEST_LEN, ScId, Sid, Source, StateDigest, StateRecord, Status, Target, UndoMethod,
};

/// The entry format this build writes and reads.
pub const FORMAT_VERSION: u16 = 1;

/// Length of an entry's MAC, a whole HMAC-SHA256 tag (§4.7).
pub const MAC_LEN: usize = TAG_LEN;

/// Prefix of every message the MAC covers. The same key seals the configuration, the rules and
/// the allowlist (§4.7), so without it a sealed file could pass as a journal entry, or the
/// reverse.
const MAC_DOMAIN: &[u8] = b"warden.journal.entry.v1\0";

/// TLV tags of the entry format, in the order they are written.
mod tag {
    pub(super) const VERSION: u16 = 0x0001;
    pub(super) const ID: u16 = 0x0002;
    pub(super) const SEQUENCE: u16 = 0x0003;
    pub(super) const TIME: u16 = 0x0004;
    pub(super) const ACTOR_SID: u16 = 0x0005;
    pub(super) const ACTOR_ELEVATED: u16 = 0x0006;
    pub(super) const SOURCE: u16 = 0x0007;
    pub(super) const SC: u16 = 0x0008;
    pub(super) const TARGET: u16 = 0x0009;
    pub(super) const BEFORE_DISPLAY: u16 = 0x000A;
    pub(super) const BEFORE_DIGEST: u16 = 0x000B;
    pub(super) const AFTER_DISPLAY: u16 = 0x000C;
    pub(super) const AFTER_DIGEST: u16 = 0x000D;
    pub(super) const UNDO: u16 = 0x000E;
    pub(super) const STATUS: u16 = 0x000F;
}

/// The keyed integrity function of the journal: HMAC-SHA256 with the config key, which only
/// SYSTEM can read (§4.7, §11.1). [`IntegrityKey`] implements it; only the broker holds that
/// key, so only the broker can seal or open entries.
pub trait JournalMac {
    /// The MAC of `message`.
    fn tag(&self, message: &[u8]) -> [u8; MAC_LEN];

    /// Whether `tag` is the MAC of `message`. Implementations compare in constant time, so that
    /// the time taken does not tell how much of a forged tag is right.
    fn verify(&self, message: &[u8], tag: &[u8; MAC_LEN]) -> bool;
}

/// The broker seals entries with the integrity key (§4.7).
impl JournalMac for IntegrityKey {
    fn tag(&self, message: &[u8]) -> [u8; MAC_LEN] {
        Self::tag(self, message)
    }

    fn verify(&self, message: &[u8], tag: &[u8; MAC_LEN]) -> bool {
        Self::verify(self, message, tag)
    }
}

/// An entry in its stored form: the canonical encoding and the MAC over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEntry {
    encoded: Vec<u8>,
    tag: [u8; MAC_LEN],
}

impl SealedEntry {
    /// Encodes `entry` and seals it.
    ///
    /// # Errors
    ///
    /// As [`Entry::encode`].
    pub fn seal(entry: &Entry, mac: &impl JournalMac) -> Result<Self, JournalError> {
        let encoded = entry.encode()?;
        let tag = mac.tag(&mac_message(&encoded));
        Ok(Self { encoded, tag })
    }

    /// A sealed entry as read from the store, not yet verified.
    #[must_use]
    pub const fn from_parts(encoded: Vec<u8>, tag: [u8; MAC_LEN]) -> Self {
        Self { encoded, tag }
    }

    /// The canonical encoding.
    #[must_use]
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// The MAC.
    #[must_use]
    pub const fn tag(&self) -> &[u8; MAC_LEN] {
        &self.tag
    }

    /// Verifies the MAC, decodes the entry and checks that it is the change `id` under which
    /// the store keeps it, so that entries swapped between records are refused too. Nothing is
    /// parsed before the MAC verifies.
    ///
    /// # Errors
    ///
    /// [`JournalError::BadMac`] when the MAC does not verify or the entry is another change,
    /// and the errors of [`Entry::decode`].
    pub fn open(&self, id: ChangeId, mac: &impl JournalMac) -> Result<Entry, JournalError> {
        if !mac.verify(&mac_message(&self.encoded), &self.tag) {
            return Err(JournalError::BadMac);
        }
        let entry = Entry::decode(&self.encoded)?;
        if entry.id() != id {
            return Err(JournalError::BadMac);
        }
        Ok(entry)
    }
}

/// The message a MAC covers: the domain prefix, then the encoding.
fn mac_message(encoded: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(MAC_DOMAIN.len() + encoded.len());
    message.extend_from_slice(MAC_DOMAIN);
    message.extend_from_slice(encoded);
    message
}

impl Entry {
    /// The canonical encoding: a TLV payload (§10.3) with every field in ascending tag order.
    /// [`Self::decode`] reads it back, and encoding what it read gives the same bytes.
    ///
    /// # Errors
    ///
    /// [`JournalError::Malformed`] when a field does not fit the format, which the bounds on
    /// targets, descriptions and SIDs rule out.
    pub fn encode(&self) -> Result<Vec<u8>, JournalError> {
        let change = self.change();
        let mut writer = TlvWriter::new();
        writer
            .put(tag::VERSION, FORMAT_VERSION)?
            .put(tag::ID, change.id.object_id())?
            .put(tag::SEQUENCE, change.sequence)?
            .put(tag::TIME, change.time_ms)?
            .put_str(tag::ACTOR_SID, change.actor.sid.as_str(), MAX_SID_LEN)?
            .put(tag::ACTOR_ELEVATED, change.actor.elevated)?
            .put(tag::SOURCE, change.source.code())?
            .put(tag::SC, change.sc.number())?
            .put_str(tag::TARGET, change.target.as_str(), MAX_TARGET_LEN)?
            .put_str(
                tag::BEFORE_DISPLAY,
                change.before.display(),
                MAX_DISPLAY_LEN,
            )?
            .put_bytes(
                tag::BEFORE_DIGEST,
                &change.before.digest().to_bytes(),
                STATE_DIGEST_LEN,
            )?
            .put_str(tag::AFTER_DISPLAY, change.after.display(), MAX_DISPLAY_LEN)?
            .put_bytes(
                tag::AFTER_DIGEST,
                &change.after.digest().to_bytes(),
                STATE_DIGEST_LEN,
            )?
            .put(tag::UNDO, change.undo.code())?
            .put(tag::STATUS, self.status().code())?;
        Ok(writer.finish())
    }

    /// Reads an entry from its canonical encoding. The format is strict: an unknown tag, a
    /// missing field, a value outside its set or an entry that breaks the rules of
    /// [`Self::begin`] is refused, so only encodings that [`Self::encode`] can produce are read.
    ///
    /// # Errors
    ///
    /// [`JournalError::Malformed`] for a TLV error, [`JournalError::UnsupportedVersion`],
    /// [`JournalError::BadField`], [`JournalError::InvalidSid`], and the errors of
    /// [`Self::begin`].
    pub fn decode(encoded: &[u8]) -> Result<Self, JournalError> {
        let mut reader = TlvReader::new(encoded, UnknownTags::Reject);
        let version: u16 = reader.required(tag::VERSION)?;
        if version != FORMAT_VERSION {
            return Err(JournalError::UnsupportedVersion { version });
        }
        let id = ChangeId::new(reader.required(tag::ID)?);
        let sequence = reader.required(tag::SEQUENCE)?;
        let time_ms = reader.required(tag::TIME)?;
        let sid = reader
            .required_str(tag::ACTOR_SID, MAX_SID_LEN)?
            .parse::<Sid>()?;
        let elevated = reader.required(tag::ACTOR_ELEVATED)?;
        let source = Source::from_code(reader.required(tag::SOURCE)?)
            .ok_or(JournalError::BadField { tag: tag::SOURCE })?;
        let sc = ScId::from_number(reader.required(tag::SC)?)
            .ok_or(JournalError::BadField { tag: tag::SC })?;
        let target =
            Target::from_stored(reader.required_str(tag::TARGET, MAX_TARGET_LEN)?.to_owned());
        let before = state(&mut reader, tag::BEFORE_DISPLAY, tag::BEFORE_DIGEST)?;
        let after = state(&mut reader, tag::AFTER_DISPLAY, tag::AFTER_DIGEST)?;
        let undo = UndoMethod::from_code(reader.required(tag::UNDO)?)
            .ok_or(JournalError::BadField { tag: tag::UNDO })?;
        let status = Status::from_code(reader.required(tag::STATUS)?)
            .ok_or(JournalError::BadField { tag: tag::STATUS })?;
        reader.finish()?;
        let change = Change {
            id,
            sequence,
            time_ms,
            actor: Actor { sid, elevated },
            source,
            sc,
            target,
            before,
            after,
            undo,
        };
        Self::from_stored(change, status)
    }
}

/// Reads a state record: its description under `display_tag` and its digest under
/// `digest_tag`, which must be exactly [`STATE_DIGEST_LEN`] bytes.
fn state(
    reader: &mut TlvReader<'_>,
    display_tag: u16,
    digest_tag: u16,
) -> Result<StateRecord, JournalError> {
    let display = reader
        .required_str(display_tag, MAX_DISPLAY_LEN)?
        .to_owned();
    let digest = reader
        .required_bytes(digest_tag, STATE_DIGEST_LEN)?
        .try_into()
        .map_err(|_| JournalError::BadField { tag: digest_tag })?;
    Ok(StateRecord::from_stored(
        display,
        StateDigest::from_bytes(digest),
    ))
}
