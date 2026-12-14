//! Version negotiation (`THREAT_MODEL.md` §10.2, client step 4).
//!
//! The client's `Hello` carries the range of protocol versions it speaks; the server answers
//! with the highest version both speak, or with [`ErrorCode::UnsupportedVersion`].

use super::error::{ErrorCode, IpcError};
use super::frame::PROTOCOL_VERSION;
use super::tlv::{TlvReader, TlvWriter, UnknownTags};

const TAG_MIN_VERSION: u16 = 0x0001;
const TAG_MAX_VERSION: u16 = 0x0002;
const TAG_VERSION: u16 = 0x0001;

/// The payload of a `Hello` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HelloRequest {
    /// The oldest version the client speaks, at least 1.
    pub min_version: u16,
    /// The newest version the client speaks, at least `min_version`.
    pub max_version: u16,
}

impl HelloRequest {
    /// What this build sends.
    pub const CURRENT: Self = Self {
        min_version: PROTOCOL_VERSION,
        max_version: PROTOCOL_VERSION,
    };

    /// Encodes the payload.
    ///
    /// # Errors
    ///
    /// [`IpcError::InvalidValue`] for a range that [`Self::decode`] would refuse.
    pub fn encode(self) -> Result<Vec<u8>, IpcError> {
        self.validate()?;
        let mut writer = TlvWriter::new();
        writer
            .put(TAG_MIN_VERSION, self.min_version)?
            .put(TAG_MAX_VERSION, self.max_version)?;
        Ok(writer.finish())
    }

    /// Decodes the payload. A request with an unknown tag is refused (§10.3).
    ///
    /// # Errors
    ///
    /// A TLV error, or [`IpcError::InvalidValue`] for version 0 or a range whose minimum is
    /// above its maximum.
    pub fn decode(payload: &[u8]) -> Result<Self, IpcError> {
        let mut reader = TlvReader::new(payload, UnknownTags::Reject);
        let request = Self {
            min_version: reader.required(TAG_MIN_VERSION)?,
            max_version: reader.required(TAG_MAX_VERSION)?,
        };
        reader.finish()?;
        request.validate()?;
        Ok(request)
    }

    const fn validate(self) -> Result<(), IpcError> {
        if self.min_version == 0 {
            return Err(IpcError::InvalidValue {
                tag: TAG_MIN_VERSION,
            });
        }
        if self.max_version < self.min_version {
            return Err(IpcError::InvalidValue {
                tag: TAG_MAX_VERSION,
            });
        }
        Ok(())
    }

    /// The highest version both sides speak.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::UnsupportedVersion`] when the ranges do not overlap.
    pub const fn negotiate(self) -> Result<HelloReply, ErrorCode> {
        if self.min_version <= PROTOCOL_VERSION && PROTOCOL_VERSION <= self.max_version {
            Ok(HelloReply {
                version: PROTOCOL_VERSION,
            })
        } else {
            Err(ErrorCode::UnsupportedVersion)
        }
    }
}

/// The payload of the reply to `Hello`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HelloReply {
    /// The version the rest of the connection uses.
    pub version: u16,
}

impl HelloReply {
    /// Encodes the payload.
    ///
    /// # Errors
    ///
    /// None in practice: the payload is a few bytes. The `Result` comes from the TLV writer.
    pub fn encode(self) -> Result<Vec<u8>, IpcError> {
        let mut writer = TlvWriter::new();
        writer.put(TAG_VERSION, self.version)?;
        Ok(writer.finish())
    }

    /// Decodes the payload. Unknown tags are skipped, so a newer server can add fields.
    ///
    /// # Errors
    ///
    /// A TLV error, or [`IpcError::InvalidValue`] when the server chose a version this build
    /// does not speak.
    pub fn decode(payload: &[u8]) -> Result<Self, IpcError> {
        let mut reader = TlvReader::new(payload, UnknownTags::Skip);
        let version: u16 = reader.required(TAG_VERSION)?;
        reader.finish()?;
        if version != PROTOCOL_VERSION {
            return Err(IpcError::InvalidValue { tag: TAG_VERSION });
        }
        Ok(Self { version })
    }
}
