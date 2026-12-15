//! The order of `RevertAll` at uninstall (`THREAT_MODEL.md` §11.1).

use core::cmp::Reverse;
use std::collections::BTreeSet;

use super::{ChangeId, Entry, JournalError, Status, UndoMethod, UndoRule};

/// What uninstall reverts, and in which order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevertPlan {
    /// Changes the broker undoes, in this order: every change except Warden's infrastructure,
    /// newest first, then the infrastructure, newest first, so that the services, the HMAC key
    /// and the directory holding the journal go last. Each step is an [`Entry::begin_undo`]
    /// with [`super::UndoScope::Uninstall`], which still stops at a drifted state for the user
    /// to decide.
    pub restore: Vec<ChangeId>,
    /// Changes undone by manual steps (Guides), newest first, listed for the user at the end.
    pub guides: Vec<ChangeId>,
}

impl RevertPlan {
    /// Plans `RevertAll` over every entry of a journal. Changes that are undone, failed or not
    /// reversible need nothing.
    ///
    /// # Errors
    ///
    /// [`JournalError::WrongStatus`] for a pending entry, which the broker settles first, and
    /// [`JournalError::DuplicateChange`] when a change ID appears twice, which would undo a
    /// change twice.
    pub fn new<'a, I>(entries: I) -> Result<Self, JournalError>
    where
        I: IntoIterator<Item = &'a Entry>,
    {
        let mut seen = BTreeSet::new();
        let mut restore = Vec::new();
        let mut guides = Vec::new();
        for entry in entries {
            if !seen.insert(entry.id()) {
                return Err(JournalError::DuplicateChange { id: entry.id() });
            }
            match entry.status() {
                Status::Applied | Status::Drifted => {}
                Status::Undone | Status::Failed => continue,
                status @ Status::Pending(_) => return Err(JournalError::WrongStatus { status }),
            }
            match entry.change().undo {
                UndoMethod::Automatic => restore.push(entry),
                UndoMethod::Guide => guides.push(entry),
                UndoMethod::None => {}
            }
        }
        // The change ID breaks ties, so the order never depends on the order of the input.
        restore.sort_by_key(|entry| {
            (
                entry.change().sc.undo_rule() == UndoRule::Uninstall,
                Reverse(entry.change().sequence),
                entry.id(),
            )
        });
        guides.sort_by_key(|entry| (Reverse(entry.change().sequence), entry.id()));
        Ok(Self {
            restore: restore.into_iter().map(Entry::id).collect(),
            guides: guides.into_iter().map(Entry::id).collect(),
        })
    }
}
