//! The frame (`THREAT_MODEL.md` §10.3): a 20-byte header and a TLV payload, exactly one per pipe
//! message. All integers are little-endian.

use super::{IpcError, Opcode};

/// The first four bytes of every frame.
pub const MAGIC: [u8; 4] = *b"WDN1";

/// The protocol version this build speaks. `Hello` and its reply always use version 1, which
/// every Warden build understands.
pub const PROTOCOL_VERSION: u16 = 1;

/// Size of the frame header.
pub const HEADER_LEN: usize = 20;

/// Largest payload, so that a whole frame fits one 64 KiB pipe message.
pub const MAX_PAYLOAD_LEN: usize = 65_516;

/// Largest frame: 65,536 bytes.
pub const MAX_FRAME_LEN: usize = HEADER_LEN + MAX_PAYLOAD_LEN;

const FLAG_RESPONSE: u16 = 1 << 0;
const FLAG_ERROR: u16 = 1 << 1;
const FLAG_PUSH: u16 = 1 << 2;
const FLAGS_ERROR_REPLY: u16 = FLAG_RESPONSE | FLAG_ERROR;

/// What a frame is. Each kind has exactly one flags value; every other combination is
/// rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameKind {
    /// Client to server. Flags `0x0000`.
    Request,
    /// The successful reply to a request. Flags `0x0001` (response).
    Response,
    /// The failed reply to a request, carrying an error payload. Flags `0x0003` (response and
    /// error).
    Error,
    /// A server-initiated message on a subscription, carrying the `request_id` of the
    /// `Subscribe` request. Flags `0x0004` (push).
    Push,
}

impl FrameKind {
    const fn flags(self) -> u16 {
        match self {
            Self::Request => 0,
            Self::Response => FLAG_RESPONSE,
            Self::Error => FLAGS_ERROR_REPLY,
            Self::Push => FLAG_PUSH,
        }
    }

    const fn from_flags(flags: u16) -> Option<Self> {
        match flags {
            0 => Some(Self::Request),
            FLAG_RESPONSE => Some(Self::Response),
            FLAGS_ERROR_REPLY => Some(Self::Error),
            FLAG_PUSH => Some(Self::Push),
            _ => None,
        }
    }
}

/// The meaning of a frame header. The magic, version, reserved field and payload length are
/// fixed by the format and checked by [`Frame::decode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrameHeader {
    /// The operation.
    pub opcode: Opcode,
    /// Chosen by the client and echoed in the reply.
    pub request_id: u32,
    /// Request, reply or push.
    pub kind: FrameKind,
}

impl FrameHeader {
    /// A request header.
    #[must_use]
    pub const fn request(opcode: Opcode, request_id: u32) -> Self {
        Self {
            opcode,
            request_id,
            kind: FrameKind::Request,
        }
    }

    /// The header of the reply to this request: same operation and `request_id`.
    #[must_use]
    pub const fn reply(self, success: bool) -> Self {
        Self {
            opcode: self.opcode,
            request_id: self.request_id,
            kind: if success {
                FrameKind::Response
            } else {
                FrameKind::Error
            },
        }
    }

    /// Whether this frame is the reply to `request`: a response or error with the same
    /// operation and `request_id`. A client drops anything else.
    #[must_use]
    pub fn answers(&self, request: &Self) -> bool {
        matches!(self.kind, FrameKind::Response | FrameKind::Error)
            && request.kind == FrameKind::Request
            && self.opcode == request.opcode
            && self.request_id == request.request_id
    }

    /// Encodes a frame with this header and `payload`.
    ///
    /// # Errors
    ///
    /// [`IpcError::PayloadTooLarge`] above [`MAX_PAYLOAD_LEN`].
    pub fn encode(&self, payload: &[u8]) -> Result<Vec<u8>, IpcError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(IpcError::PayloadTooLarge);
        }
        let payload_len = u32::try_from(payload.len()).map_err(|_| IpcError::PayloadTooLarge)?;
        // At most MAX_FRAME_LEN: the payload length was checked above.
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&MAGIC);
        frame.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        frame.extend_from_slice(&self.opcode.code().to_le_bytes());
        frame.extend_from_slice(&self.request_id.to_le_bytes());
        frame.extend_from_slice(&self.kind.flags().to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&payload_len.to_le_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
    }
}

/// A decoded frame: its header and a view of its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The header.
    pub header: FrameHeader,
    /// The TLV payload, not yet decoded: its schema depends on the operation.
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Decodes one pipe message.
    ///
    /// The checks run in this order: size between [`HEADER_LEN`] and [`MAX_FRAME_LEN`],
    /// `payload_len` equal to the rest of the message (before any other field is interpreted,
    /// §10.3), magic, version, flags, reserved field, opcode. A message that fails any of them is
    /// not answered: the server closes the connection, because a reply could not be matched
    /// to a request reliably.
    ///
    /// # Errors
    ///
    /// The [`IpcError`] of the first check that fails.
    pub fn decode(message: &'a [u8]) -> Result<Self, IpcError> {
        if message.len() > MAX_FRAME_LEN {
            return Err(IpcError::FrameTooLong);
        }
        let (header, payload) = message
            .split_at_checked(HEADER_LEN)
            .ok_or(IpcError::FrameTooShort)?;
        let header: &[u8; HEADER_LEN] = header.try_into().map_err(|_| IpcError::FrameTooShort)?;
        let [
            m0,
            m1,
            m2,
            m3,
            v0,
            v1,
            o0,
            o1,
            r0,
            r1,
            r2,
            r3,
            f0,
            f1,
            z0,
            z1,
            l0,
            l1,
            l2,
            l3,
        ] = *header;
        let payload_len = u32::from_le_bytes([l0, l1, l2, l3]);
        if usize::try_from(payload_len).ok() != Some(payload.len()) {
            return Err(IpcError::LengthMismatch);
        }
        if [m0, m1, m2, m3] != MAGIC {
            return Err(IpcError::BadMagic);
        }
        let version = u16::from_le_bytes([v0, v1]);
        if version != PROTOCOL_VERSION {
            return Err(IpcError::UnsupportedVersion { version });
        }
        let flags = u16::from_le_bytes([f0, f1]);
        let kind = FrameKind::from_flags(flags).ok_or(IpcError::BadFlags { flags })?;
        if [z0, z1] != [0, 0] {
            return Err(IpcError::ReservedNotZero);
        }
        let code = u16::from_le_bytes([o0, o1]);
        let opcode = Opcode::from_code(code).ok_or(IpcError::UnknownOpcode { code })?;
        Ok(Self {
            header: FrameHeader {
                opcode,
                request_id: u32::from_le_bytes([r0, r1, r2, r3]),
                kind,
            },
            payload,
        })
    }
}
