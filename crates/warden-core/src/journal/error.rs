//! Errors of the journal model.

use core::fmt;

use crate::ipc::IpcError;

use super::{ChangeId, ScId, Status, UndoMethod};

/// Why the journal model refused an entry, a transition or a stored entry.
///
/// Errors name change IDs, SC IDs, statuses and TLV tags, none of which is secret; never a
/// target, a state, a backup or a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JournalError {
    /// A change ID that is not 32 hexadecimal digits.
    InvalidChangeId,
    /// A SID that is not in the canonical string form.
    InvalidSid,
    /// An undo method that the SC ID does not allow (`THREAT_MODEL.md` §11).
    UndoMethodNotAllowed {
        /// The SC ID of the change.
        sc: ScId,
        /// The undo method it was given.
        method: UndoMethod,
    },
    /// The before-state and the after-state are the same: there is no change to journal, and
    /// an interrupted one could not be settled from the observed state.
    NoChange,
    /// The operation needs the entry in another status.
    WrongStatus {
        /// The entry's status.
        status: Status,
    },
    /// The change is undone by manual steps (a Guide), which Warden shows instead.
    UndoIsGuide,
    /// The change cannot be undone, or left nothing to undo.
    NotReversible,
    /// Warden's own infrastructure is reverted only by uninstall.
    UninstallOnly,
    /// The current state is no longer the after-state: the user sees both states and chooses
    /// (`THREAT_MODEL.md` §11.1).
    Drifted,
    /// The backup is not the before-state recorded with the change.
    BackupMismatch,
    /// The MAC of a stored entry does not verify.
    BadMac,
    /// A stored entry is not a valid TLV payload.
    Malformed(IpcError),
    /// A stored entry in a format version this build does not read.
    UnsupportedVersion {
        /// The version in the entry.
        version: u16,
    },
    /// A field holds a value outside its set (an unknown status, source, undo method or SC
    /// number), or a digest of the wrong length.
    BadField {
        /// The field's tag.
        tag: u16,
    },
    /// The same change ID appears twice in one journal.
    DuplicateChange {
        /// The repeated ID.
        id: ChangeId,
    },
}

impl From<IpcError> for JournalError {
    fn from(error: IpcError) -> Self {
        Self::Malformed(error)
    }
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChangeId => f.write_str("a change ID is 32 hexadecimal digits"),
            Self::InvalidSid => f.write_str("not a SID in canonical string form"),
            Self::UndoMethodNotAllowed { sc, method } => {
                write!(f, "{sc} does not allow the undo method {method}")
            }
            Self::NoChange => f.write_str("the before-state and the after-state are the same"),
            Self::WrongStatus { status } => write!(f, "not possible for a change that is {status}"),
            Self::UndoIsGuide => f.write_str("this change is undone by following its guide"),
            Self::NotReversible => f.write_str("this change cannot be undone"),
            Self::UninstallOnly => f.write_str("this change is reverted only by uninstalling"),
            Self::Drifted => f.write_str("the setting changed since Warden applied this change"),
            Self::BackupMismatch => f.write_str("the backup does not match the journal"),
            Self::BadMac => f.write_str("a journal entry failed its integrity check"),
            Self::Malformed(error) => write!(f, "a journal entry is malformed: {error}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "journal entry format version {version} is not supported")
            }
            Self::BadField { tag } => write!(f, "journal entry field 0x{tag:04x} is invalid"),
            Self::DuplicateChange { id } => write!(f, "change {id} appears twice"),
        }
    }
}

impl std::error::Error for JournalError {}
