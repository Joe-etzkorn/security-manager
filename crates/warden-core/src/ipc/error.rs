//! Decoding errors and error replies (`THREAT_MODEL.md` §10.3).

use core::fmt;

use super::tlv::{TlvReader, TlvWriter, UnknownTags};

/// Why a frame or a payload was rejected.
///
/// Each variant names the rule that was broken. Tags, opcodes, versions and flags are protocol
/// metadata and may appear; no value from a field ever does. None of this is sent to the peer:
/// a server answers with an [`ErrorCode`] or closes the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcError {
    /// The message is shorter than the frame header.
    FrameTooShort,
    /// The message is longer than [`super::MAX_FRAME_LEN`].
    FrameTooLong,
    /// `payload_len` does not match the size of the message.
    LengthMismatch,
    /// The frame does not start with [`super::MAGIC`].
    BadMagic,
    /// A protocol version this build does not speak.
    UnsupportedVersion {
        /// The version in the frame.
        version: u16,
    },
    /// A flags combination other than the four of [`super::FrameKind`].
    BadFlags {
        /// The flags in the frame.
        flags: u16,
    },
    /// The reserved header field is not zero.
    ReservedNotZero,
    /// An opcode outside the table of §10.5.
    UnknownOpcode {
        /// The opcode in the frame.
        code: u16,
    },
    /// A payload larger than [`super::MAX_PAYLOAD_LEN`] was about to be written.
    PayloadTooLarge,
    /// A record header or value runs past the end of the payload.
    Truncated,
    /// A record tag is not greater than the one before it.
    TagsNotAscending {
        /// The offending tag.
        tag: u16,
    },
    /// A tag the operation does not define, in a payload that must not have any.
    UnknownTag {
        /// The unknown tag.
        tag: u16,
    },
    /// A required field is absent.
    MissingField {
        /// The missing tag.
        tag: u16,
    },
    /// A fixed-size value has the wrong length.
    BadLength {
        /// The field's tag.
        tag: u16,
    },
    /// A boolean other than 0 or 1.
    BadBool {
        /// The field's tag.
        tag: u16,
    },
    /// A string that is not UTF-8.
    InvalidUtf8 {
        /// The field's tag.
        tag: u16,
    },
    /// A string that contains NUL.
    ContainsNul {
        /// The field's tag.
        tag: u16,
    },
    /// A string or byte field longer than the field allows.
    TooLong {
        /// The field's tag.
        tag: u16,
    },
    /// A value that is well formed but outside the field's rules.
    InvalidValue {
        /// The field's tag.
        tag: u16,
    },
    /// The decoder asked for a tag not greater than the one before: a defect in Warden, never
    /// caused by input.
    FieldOrder {
        /// The tag asked for.
        tag: u16,
    },
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooShort => f.write_str("the message is shorter than a frame header"),
            Self::FrameTooLong => f.write_str("the message is longer than the largest frame"),
            Self::LengthMismatch => f.write_str("the payload length does not match the message"),
            Self::BadMagic => f.write_str("the message is not a Warden frame"),
            Self::UnsupportedVersion { version } => {
                write!(f, "protocol version {version} is not supported")
            }
            Self::BadFlags { flags } => write!(f, "frame flags {flags:#06x} are not valid"),
            Self::ReservedNotZero => f.write_str("the reserved header field is not zero"),
            Self::UnknownOpcode { code } => write!(f, "opcode {code:#06x} does not exist"),
            Self::PayloadTooLarge => f.write_str("the payload is larger than a frame allows"),
            Self::Truncated => f.write_str("a record runs past the end of the payload"),
            Self::TagsNotAscending { tag } => {
                write!(f, "tag {tag:#06x} is not greater than the tag before it")
            }
            Self::UnknownTag { tag } => write!(f, "tag {tag:#06x} is not defined here"),
            Self::MissingField { tag } => write!(f, "required tag {tag:#06x} is missing"),
            Self::BadLength { tag } => write!(f, "tag {tag:#06x} has the wrong length"),
            Self::BadBool { tag } => write!(f, "tag {tag:#06x} is not a valid boolean"),
            Self::InvalidUtf8 { tag } => write!(f, "tag {tag:#06x} is not valid UTF-8"),
            Self::ContainsNul { tag } => write!(f, "tag {tag:#06x} contains NUL"),
            Self::TooLong { tag } => write!(f, "tag {tag:#06x} is longer than allowed"),
            Self::InvalidValue { tag } => write!(f, "tag {tag:#06x} has a value out of range"),
            Self::FieldOrder { tag } => write!(f, "tag {tag:#06x} was read out of order"),
        }
    }
}

impl core::error::Error for IpcError {}

const TAG_CODE: u16 = 0x0001;
const TAG_KEY: u16 = 0x0002;

/// Longest message key in an error reply.
pub const MAX_MESSAGE_KEY_LEN: usize = 64;

/// The connection-level error codes a server sends (§10.3). Operation-specific codes are added
/// with their operations; a client keeps the number and key of a code it does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The payload does not follow the operation's schema.
    MalformedRequest,
    /// The client and the server have no protocol version in common.
    UnsupportedVersion,
    /// `Hello` must be the first request on a connection, and only the first.
    OutOfSequence,
    /// The operation is not served on this pipe.
    WrongEndpoint,
    /// An E-class operation from a client whose token is not elevated.
    ElevationRequired,
    /// The server failed; the details are in its own log.
    Internal,
}

impl ErrorCode {
    /// Every connection-level code.
    pub const ALL: [Self; 6] = [
        Self::MalformedRequest,
        Self::UnsupportedVersion,
        Self::OutOfSequence,
        Self::WrongEndpoint,
        Self::ElevationRequired,
        Self::Internal,
    ];

    /// The wire value.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::MalformedRequest => 1,
            Self::UnsupportedVersion => 2,
            Self::OutOfSequence => 3,
            Self::WrongEndpoint => 4,
            Self::ElevationRequired => 5,
            Self::Internal => 6,
        }
    }

    /// The code with this wire value, if this build knows it.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::MalformedRequest),
            2 => Some(Self::UnsupportedVersion),
            3 => Some(Self::OutOfSequence),
            4 => Some(Self::WrongEndpoint),
            5 => Some(Self::ElevationRequired),
            6 => Some(Self::Internal),
            _ => None,
        }
    }

    /// The fixed message key: a stable identifier that the client turns into text.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::MalformedRequest => "request.malformed",
            Self::UnsupportedVersion => "protocol.unsupported_version",
            Self::OutOfSequence => "protocol.out_of_sequence",
            Self::WrongEndpoint => "operation.wrong_endpoint",
            Self::ElevationRequired => "operation.elevation_required",
            Self::Internal => "server.internal",
        }
    }

    /// The payload of an error frame carrying this code.
    ///
    /// # Errors
    ///
    /// None in practice: the payload is a few bytes. The `Result` comes from the TLV writer.
    pub fn encode_payload(self) -> Result<Vec<u8>, IpcError> {
        let mut writer = TlvWriter::new();
        writer
            .put(TAG_CODE, self.code())?
            .put_str(TAG_KEY, self.key(), MAX_MESSAGE_KEY_LEN)?;
        Ok(writer.finish())
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// An error reply as a client receives it: the wire code and its message key.
///
/// A newer server may send a code this build does not know; [`Self::known`] is then `None`
/// and the key is all there is to show. The key is checked to be a short identifier, so a
/// server cannot push free text through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorReply<'a> {
    /// The wire code.
    pub code: u16,
    /// The message key: 1 to 64 bytes of `a-z`, `0-9`, `.` and `_`.
    pub key: &'a str,
}

impl<'a> ErrorReply<'a> {
    /// Decodes the payload of an error frame. Unknown tags are skipped (§10.3: replies may
    /// carry fields a newer server added).
    ///
    /// # Errors
    ///
    /// A TLV error, [`IpcError::MissingField`] or [`IpcError::InvalidValue`] for a key that is
    /// not an identifier.
    pub fn decode(payload: &'a [u8]) -> Result<Self, IpcError> {
        let mut reader = TlvReader::new(payload, UnknownTags::Skip);
        let code = reader.required(TAG_CODE)?;
        let key = reader.required_str(TAG_KEY, MAX_MESSAGE_KEY_LEN)?;
        reader.finish()?;
        if !is_message_key(key) {
            return Err(IpcError::InvalidValue { tag: TAG_KEY });
        }
        Ok(Self { code, key })
    }

    /// The code, if this build knows it.
    #[must_use]
    pub const fn known(&self) -> Option<ErrorCode> {
        ErrorCode::from_code(self.code)
    }
}

/// Whether `key` is a message key: 1 to 64 bytes of `a-z`, `0-9`, `.` and `_`.
fn is_message_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_MESSAGE_KEY_LEN
        && key
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_'))
}
