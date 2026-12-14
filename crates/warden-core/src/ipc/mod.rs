//! The IPC protocol of `THREAT_MODEL.md` §10 without the pipes themselves: frames, the TLV
//! payload encoding, the closed set of operations, error replies, version negotiation and the
//! per-connection rules a server applies before it runs anything.
//!
//! The named pipes, and the client and server checks that need Windows APIs (image path,
//! signer, token, session), belong to `warden-sys`. Everything here is platform independent,
//! so it is tested and fuzzed on any host (D19).
//!
//! Every decoder treats its input as hostile: it checks each length before using it, never
//! panics, never allocates in proportion to a length it has not checked, and reports errors
//! that name the rule broken, never a value taken from the input.

mod connection;
mod error;
mod frame;
mod hello;
mod opcode;
mod tlv;

#[cfg(test)]
mod tests;

pub use connection::{Admitted, ClientPrivilege, Endpoint, Refusal, ServerConnection};
pub use error::{ErrorCode, ErrorReply, IpcError, MAX_MESSAGE_KEY_LEN};
pub use frame::{
    Frame, FrameHeader, FrameKind, HEADER_LEN, MAGIC, MAX_FRAME_LEN, MAX_PAYLOAD_LEN,
    PROTOCOL_VERSION,
};
pub use hello::{HelloReply, HelloRequest};
pub use opcode::{Opcode, OperationClass};
pub use tlv::{ObjectId, TlvReader, TlvWriter, UnknownTags, Value};
