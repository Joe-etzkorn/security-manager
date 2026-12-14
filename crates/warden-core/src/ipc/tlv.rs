//! The TLV payload encoding (`THREAT_MODEL.md` §10.3).
//!
//! A payload is a sequence of records: `tag` (u16), `len` (u16), then `len` bytes of value.
//! Tags are strictly ascending, which rejects duplicates and gives every payload exactly one
//! encoding. Value types are fixed per tag: integers of 1, 2, 4 or 8 bytes, booleans of one
//! byte (0 or 1), 16-byte object IDs, UTF-8 strings without NUL, and byte strings, the last two
//! with a per-tag maximum length.

use super::IpcError;
use super::frame::MAX_PAYLOAD_LEN;

/// Size of a record header: tag and length.
const RECORD_HEADER_LEN: usize = 4;

/// A Warden object ID: an alert, change, quarantine item or honeyfile (§10.4). IPC names
/// objects by ID and never by path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectId(pub [u8; 16]);

/// A fixed-size value type. Each has exactly one encoding, so decoding is canonical.
pub trait Value: Sized {
    /// The encoded form.
    type Bytes: AsRef<[u8]>;

    /// Decodes the value of the record with tag `tag`.
    ///
    /// # Errors
    ///
    /// [`IpcError::BadLength`] for the wrong size and [`IpcError::BadBool`] for a boolean
    /// other than 0 or 1.
    fn decode(tag: u16, bytes: &[u8]) -> Result<Self, IpcError>;

    /// Encodes the value.
    fn encode(self) -> Self::Bytes;
}

macro_rules! integer_values {
    ($($int:ty),+) => {
        $(
            impl Value for $int {
                type Bytes = [u8; size_of::<$int>()];

                fn decode(tag: u16, bytes: &[u8]) -> Result<Self, IpcError> {
                    bytes
                        .try_into()
                        .map(<$int>::from_le_bytes)
                        .map_err(|_| IpcError::BadLength { tag })
                }

                fn encode(self) -> Self::Bytes {
                    self.to_le_bytes()
                }
            }
        )+
    };
}

integer_values!(u8, u16, u32, u64);

impl Value for bool {
    type Bytes = [u8; 1];

    fn decode(tag: u16, bytes: &[u8]) -> Result<Self, IpcError> {
        match bytes {
            [0] => Ok(false),
            [1] => Ok(true),
            [_] => Err(IpcError::BadBool { tag }),
            _ => Err(IpcError::BadLength { tag }),
        }
    }

    fn encode(self) -> Self::Bytes {
        [u8::from(self)]
    }
}

impl Value for ObjectId {
    type Bytes = [u8; 16];

    fn decode(tag: u16, bytes: &[u8]) -> Result<Self, IpcError> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| IpcError::BadLength { tag })
    }

    fn encode(self) -> Self::Bytes {
        self.0
    }
}

/// How a decoder treats a tag its schema does not define (§10.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnknownTags {
    /// Requests: an unknown tag rejects the payload, so a client cannot smuggle fields past an
    /// older server.
    Reject,
    /// Replies and pushes: unknown tags are skipped, so a newer server can add fields.
    Skip,
}

/// Reads a TLV payload.
///
/// The caller asks for the fields of its schema in ascending tag order and then calls
/// [`Self::finish`]. Every record the reader passes is checked (structure, ascending order,
/// and whether its tag may be unknown), including records it skips, so a malformed payload is
/// rejected even where the caller does not read it.
#[derive(Clone, Debug)]
pub struct TlvReader<'a> {
    rest: &'a [u8],
    next: Option<(u16, &'a [u8])>,
    last_record_tag: Option<u16>,
    last_asked_tag: Option<u16>,
    unknown: UnknownTags,
}

impl<'a> TlvReader<'a> {
    /// A reader over `payload`.
    #[must_use]
    pub const fn new(payload: &'a [u8], unknown: UnknownTags) -> Self {
        Self {
            rest: payload,
            next: None,
            last_record_tag: None,
            last_asked_tag: None,
            unknown,
        }
    }

    /// The next record, parsed and checked but not consumed.
    fn peek(&mut self) -> Result<Option<(u16, &'a [u8])>, IpcError> {
        if self.next.is_none() && !self.rest.is_empty() {
            let (header, rest) = self
                .rest
                .split_at_checked(RECORD_HEADER_LEN)
                .ok_or(IpcError::Truncated)?;
            let [t0, t1, l0, l1] =
                <[u8; RECORD_HEADER_LEN]>::try_from(header).map_err(|_| IpcError::Truncated)?;
            let tag = u16::from_le_bytes([t0, t1]);
            let len = usize::from(u16::from_le_bytes([l0, l1]));
            let (value, rest) = rest.split_at_checked(len).ok_or(IpcError::Truncated)?;
            if self.last_record_tag.is_some_and(|last| tag <= last) {
                return Err(IpcError::TagsNotAscending { tag });
            }
            self.last_record_tag = Some(tag);
            self.rest = rest;
            self.next = Some((tag, value));
        }
        Ok(self.next)
    }

    /// Accepts or rejects a record whose tag the schema does not define.
    const fn unknown_record(&self, tag: u16) -> Result<(), IpcError> {
        match self.unknown {
            UnknownTags::Reject => Err(IpcError::UnknownTag { tag }),
            UnknownTags::Skip => Ok(()),
        }
    }

    /// The raw value of `tag`, or `None` when the payload does not have it.
    fn raw(&mut self, tag: u16) -> Result<Option<&'a [u8]>, IpcError> {
        if self.last_asked_tag.is_some_and(|last| tag <= last) {
            return Err(IpcError::FieldOrder { tag });
        }
        self.last_asked_tag = Some(tag);
        while let Some((record_tag, value)) = self.peek()? {
            if record_tag > tag {
                // Absent; the record stays pending for a later, larger tag.
                return Ok(None);
            }
            self.next = None;
            if record_tag == tag {
                return Ok(Some(value));
            }
            self.unknown_record(record_tag)?;
        }
        Ok(None)
    }

    /// An optional fixed-size field.
    ///
    /// # Errors
    ///
    /// A structural error in a record read on the way, an unknown tag in a request, or the
    /// value's own decoding error.
    pub fn optional<T: Value>(&mut self, tag: u16) -> Result<Option<T>, IpcError> {
        self.raw(tag)?
            .map(|bytes| T::decode(tag, bytes))
            .transpose()
    }

    /// A required fixed-size field.
    ///
    /// # Errors
    ///
    /// As [`Self::optional`], and [`IpcError::MissingField`] when the field is absent.
    pub fn required<T: Value>(&mut self, tag: u16) -> Result<T, IpcError> {
        self.optional(tag)?.ok_or(IpcError::MissingField { tag })
    }

    /// An optional UTF-8 string of at most `max_len` bytes, without NUL.
    ///
    /// # Errors
    ///
    /// As [`Self::optional`], and [`IpcError::TooLong`], [`IpcError::InvalidUtf8`] or
    /// [`IpcError::ContainsNul`].
    pub fn optional_str(&mut self, tag: u16, max_len: usize) -> Result<Option<&'a str>, IpcError> {
        self.raw(tag)?
            .map(|bytes| decode_str(tag, bytes, max_len))
            .transpose()
    }

    /// A required UTF-8 string of at most `max_len` bytes, without NUL.
    ///
    /// # Errors
    ///
    /// As [`Self::optional_str`], and [`IpcError::MissingField`].
    pub fn required_str(&mut self, tag: u16, max_len: usize) -> Result<&'a str, IpcError> {
        self.optional_str(tag, max_len)?
            .ok_or(IpcError::MissingField { tag })
    }

    /// An optional byte string of at most `max_len` bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::optional`], and [`IpcError::TooLong`].
    pub fn optional_bytes(
        &mut self,
        tag: u16,
        max_len: usize,
    ) -> Result<Option<&'a [u8]>, IpcError> {
        self.raw(tag)?
            .map(|bytes| {
                if bytes.len() > max_len {
                    Err(IpcError::TooLong { tag })
                } else {
                    Ok(bytes)
                }
            })
            .transpose()
    }

    /// A required byte string of at most `max_len` bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::optional_bytes`], and [`IpcError::MissingField`].
    pub fn required_bytes(&mut self, tag: u16, max_len: usize) -> Result<&'a [u8], IpcError> {
        self.optional_bytes(tag, max_len)?
            .ok_or(IpcError::MissingField { tag })
    }

    /// Checks the records after the last field asked for: each must be well formed, in
    /// ascending order, and allowed as an unknown tag.
    ///
    /// # Errors
    ///
    /// The first structural error, or [`IpcError::UnknownTag`] in a request.
    pub fn finish(mut self) -> Result<(), IpcError> {
        while let Some((tag, _)) = self.peek()? {
            self.next = None;
            self.unknown_record(tag)?;
        }
        Ok(())
    }
}

/// Checks a string value: length, UTF-8 and no NUL.
fn decode_str(tag: u16, bytes: &[u8], max_len: usize) -> Result<&str, IpcError> {
    if bytes.len() > max_len {
        return Err(IpcError::TooLong { tag });
    }
    let text = core::str::from_utf8(bytes).map_err(|_| IpcError::InvalidUtf8 { tag })?;
    if text.contains('\0') {
        return Err(IpcError::ContainsNul { tag });
    }
    Ok(text)
}

/// Writes a TLV payload. It applies the reader's rules, so Warden never sends a payload that
/// it would itself refuse.
#[derive(Clone, Debug, Default)]
pub struct TlvWriter {
    payload: Vec<u8>,
    last_tag: Option<u16>,
}

impl TlvWriter {
    /// An empty payload.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            payload: Vec::new(),
            last_tag: None,
        }
    }

    /// Appends a fixed-size field.
    ///
    /// # Errors
    ///
    /// [`IpcError::TagsNotAscending`] when `tag` is not greater than the previous tag, and
    /// [`IpcError::PayloadTooLarge`] past [`MAX_PAYLOAD_LEN`].
    pub fn put<T: Value>(&mut self, tag: u16, value: T) -> Result<&mut Self, IpcError> {
        self.record(tag, value.encode().as_ref())
    }

    /// Appends a string of at most `max_len` bytes, without NUL.
    ///
    /// # Errors
    ///
    /// As [`Self::put`], and [`IpcError::TooLong`] or [`IpcError::ContainsNul`].
    pub fn put_str(
        &mut self,
        tag: u16,
        value: &str,
        max_len: usize,
    ) -> Result<&mut Self, IpcError> {
        if value.len() > max_len {
            return Err(IpcError::TooLong { tag });
        }
        if value.contains('\0') {
            return Err(IpcError::ContainsNul { tag });
        }
        self.record(tag, value.as_bytes())
    }

    /// Appends a byte string of at most `max_len` bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::put`], and [`IpcError::TooLong`].
    pub fn put_bytes(
        &mut self,
        tag: u16,
        value: &[u8],
        max_len: usize,
    ) -> Result<&mut Self, IpcError> {
        if value.len() > max_len {
            return Err(IpcError::TooLong { tag });
        }
        self.record(tag, value)
    }

    fn record(&mut self, tag: u16, value: &[u8]) -> Result<&mut Self, IpcError> {
        if self.last_tag.is_some_and(|last| tag <= last) {
            return Err(IpcError::TagsNotAscending { tag });
        }
        let len = u16::try_from(value.len()).map_err(|_| IpcError::PayloadTooLarge)?;
        let new_len = self
            .payload
            .len()
            .checked_add(RECORD_HEADER_LEN)
            .and_then(|len| len.checked_add(value.len()))
            .filter(|&len| len <= MAX_PAYLOAD_LEN)
            .ok_or(IpcError::PayloadTooLarge)?;
        self.payload
            .reserve_exact(new_len.saturating_sub(self.payload.len()));
        self.payload.extend_from_slice(&tag.to_le_bytes());
        self.payload.extend_from_slice(&len.to_le_bytes());
        self.payload.extend_from_slice(value);
        self.last_tag = Some(tag);
        Ok(self)
    }

    /// The encoded payload.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.payload
    }
}
