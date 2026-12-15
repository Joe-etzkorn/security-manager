//! The change journal model (`THREAT_MODEL.md` §11.1): every system change Warden makes is
//! journaled before it happens, can be undone with `warden undo <id>`, and is reverted at
//! uninstall (CLAUDE.md §3 principle 3).
//!
//! This module holds the rules; the broker (`warden-svc`) holds the journal database, the
//! backups, the HMAC key and the mechanisms that change the system. For each change the broker:
//!
//! 1. records the before-state in a backup and journals an [`Entry`] as pending
//!    ([`Entry::begin`]), sealed with the config key ([`SealedEntry`]);
//! 2. makes the change, reads the state back and settles the entry ([`Entry::settle`]): applied,
//!    failed or drifted. A crash between the two leaves the entry pending, and the broker settles
//!    it at the next start (AC1.11);
//! 3. on undo, checks that the change may be undone and that nothing else changed the state
//!    since ([`Entry::begin_undo`]), checks the backup against the journal
//!    ([`Entry::check_backup`]), restores it and settles the entry again;
//! 4. at uninstall, follows a [`RevertPlan`].
//!
//! Entries never hold a state itself, only a redacted description (D14) and a digest; the
//! before-state lives in the backup, which only SYSTEM and Administrators can read (§4.6).

mod catalog;
mod entry;
mod error;
mod plan;
mod seal;

#[cfg(test)]
mod tests;

pub use catalog::{ScId, UndoRule};
pub use entry::{
    Actor, Change, ChangeId, Entry, Intent, MAX_DISPLAY_LEN, MAX_TARGET_LEN, OnDrift,
    STATE_DIGEST_LEN, Sid, Source, StateDigest, StateRecord, Status, Target, UndoMethod, UndoScope,
};
pub use error::JournalError;
pub use plan::RevertPlan;
pub use seal::{FORMAT_VERSION, JournalMac, MAC_LEN, SealedEntry};
