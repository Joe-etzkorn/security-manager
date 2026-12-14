//! The rules a server applies to every decoded frame before it runs anything
//! (`THREAT_MODEL.md` §10.2 and §10.5).
//!
//! The checks that need Windows (client image path and signer, session, token, and the PID and
//! creation time re-checked before each E-class operation) run in `warden-sys` and the services.
//! Their outcome reaches this module as a [`ClientPrivilege`]; what to admit is decided here, in
//! code that is tested on any host.

use super::error::ErrorCode;
use super::frame::{FrameHeader, FrameKind};
use super::hello::{HelloReply, HelloRequest};
use super::opcode::{Opcode, OperationClass};

/// The pipes of §10.1 that carry this protocol.
///
/// The agent-events pipe has no variant yet: its operations are specified with the collector
/// in Phase 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    /// `\\.\pipe\Warden.Control.<SessionId>`: the broker, for the agent and CLI of one session.
    Control,
    /// `\\.\pipe\Warden.Internal`: the broker, for the collector.
    Internal,
    /// `\\.\pipe\Warden.Vault.<SessionId>`: the agent, for the CLI of the same user.
    Vault,
}

impl Endpoint {
    /// Whether this pipe serves `opcode`: `Hello` everywhere, R, P and E operations on the
    /// control pipe, internal operations on the internal pipe and vault operations on the vault
    /// pipe.
    #[must_use]
    pub const fn serves(self, opcode: Opcode) -> bool {
        matches!(
            (self, opcode.class()),
            (_, OperationClass::Handshake)
                | (
                    Self::Control,
                    OperationClass::Read | OperationClass::Protective | OperationClass::Elevated
                )
                | (Self::Internal, OperationClass::Internal)
                | (Self::Vault, OperationClass::Vault)
        )
    }
}

/// What the server learned from the client's token, read at identification level when the
/// client connected (§10.2, server step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientPrivilege {
    /// The token is `TokenElevationTypeFull` with the Administrators group enabled. Only the
    /// CLI started through UAC holds such a token; the agent never does.
    pub elevated: bool,
}

/// Why a frame is not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// Send an error reply with this code. The connection stays open.
    Reply(ErrorCode),
    /// Close the connection without a reply: the client sent a frame that is not a request.
    Close,
}

/// A request that passed [`ServerConnection::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Admitted {
    /// Run [`ServerConnection::hello`] with the payload.
    Hello,
    /// Decode the payload with the operation's schema and run it.
    Operation(Opcode),
}

/// The protocol state of one server-side connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServerConnection {
    endpoint: Endpoint,
    negotiated: bool,
}

impl ServerConnection {
    /// A new connection on `endpoint`, waiting for `Hello`.
    #[must_use]
    pub const fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            negotiated: false,
        }
    }

    /// The pipe this connection belongs to.
    #[must_use]
    pub const fn endpoint(&self) -> Endpoint {
        self.endpoint
    }

    /// Whether `Hello` has succeeded.
    #[must_use]
    pub const fn is_negotiated(&self) -> bool {
        self.negotiated
    }

    /// Decides whether a decoded frame may run. The checks, in order: the frame is a request;
    /// it is `Hello` exactly when no `Hello` has succeeded yet; this pipe serves the operation;
    /// an E-class operation comes from an elevated client.
    ///
    /// # Errors
    ///
    /// [`Refusal::Close`] for a frame that is not a request, otherwise [`Refusal::Reply`] with
    /// [`ErrorCode::OutOfSequence`], [`ErrorCode::WrongEndpoint`] or
    /// [`ErrorCode::ElevationRequired`].
    pub const fn admit(
        &self,
        header: &FrameHeader,
        client: ClientPrivilege,
    ) -> Result<Admitted, Refusal> {
        if !matches!(header.kind, FrameKind::Request) {
            return Err(Refusal::Close);
        }
        let is_hello = matches!(header.opcode, Opcode::Hello);
        // Hello before anything else, and only once.
        if is_hello == self.negotiated {
            return Err(Refusal::Reply(ErrorCode::OutOfSequence));
        }
        if !self.endpoint.serves(header.opcode) {
            return Err(Refusal::Reply(ErrorCode::WrongEndpoint));
        }
        if matches!(header.opcode.class(), OperationClass::Elevated) && !client.elevated {
            return Err(Refusal::Reply(ErrorCode::ElevationRequired));
        }
        Ok(if is_hello {
            Admitted::Hello
        } else {
            Admitted::Operation(header.opcode)
        })
    }

    /// Runs an admitted `Hello`: decodes the payload and negotiates the version. The connection
    /// accepts other operations only after this succeeds; after a failure the client may send
    /// `Hello` again.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::OutOfSequence`] after a successful `Hello`,
    /// [`ErrorCode::MalformedRequest`] for a payload that does not decode, and
    /// [`ErrorCode::UnsupportedVersion`] when the version ranges do not overlap.
    pub fn hello(&mut self, payload: &[u8]) -> Result<HelloReply, ErrorCode> {
        if self.negotiated {
            return Err(ErrorCode::OutOfSequence);
        }
        let request = HelloRequest::decode(payload).map_err(|_| ErrorCode::MalformedRequest)?;
        let reply = request.negotiate()?;
        self.negotiated = true;
        Ok(reply)
    }
}
