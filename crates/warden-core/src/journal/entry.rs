//! Journal entries and their status transitions (`THREAT_MODEL.md` §11.1).

use core::fmt;
use core::str::FromStr;

use sha2::{Digest as _, Sha256};

use crate::ipc::ObjectId;
use crate::redact::text::TextRedactor;

use super::{JournalError, ScId, UndoRule};

/// Longest target an entry keeps, in bytes of redacted text. A Windows path can be 32,767
/// characters and redaction can lengthen text, so longer targets are shortened.
pub const MAX_TARGET_LEN: usize = 2048;

/// Longest description of a state an entry keeps, in bytes of redacted text.
pub const MAX_DISPLAY_LEN: usize = 1024;

/// Length of a [`StateDigest`].
pub const STATE_DIGEST_LEN: usize = 32;

/// Longest canonical SID: `S-1-`, an authority of at most 10 digits and 15 sub-authorities of
/// at most 10 digits, each after a dash.
pub(crate) const MAX_SID_LEN: usize = 4 + 10 + 15 * 11;

/// What ends a shortened target or description.
const ELLIPSIS: &str = "...";

/// Prefix of every state digest, so it can never equal another SHA-256 that Warden computes
/// (a file hash or a rule-pack hash) over the same bytes.
const STATE_DOMAIN: &[u8] = b"warden.journal.state.v1\0";

/// The ID of a journal entry: the [`ObjectId`] that IPC uses for changes (§10.4).
///
/// It is written as 32 lower-case hexadecimal digits, in `warden undo <id>` and as the name of
/// the entry's backup directory, so it can never carry a path separator. The broker draws it
/// from the operating system's random number generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChangeId(ObjectId);

impl ChangeId {
    /// The change with IPC object ID `id`.
    #[must_use]
    pub const fn new(id: ObjectId) -> Self {
        Self(id)
    }

    /// The IPC object ID.
    #[must_use]
    pub const fn object_id(self) -> ObjectId {
        self.0
    }
}

impl fmt::Display for ChangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl FromStr for ChangeId {
    type Err = JournalError;

    /// Reads 32 hexadecimal digits in either case.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text.as_bytes();
        if digits.len() != 2 * size_of::<ObjectId>() {
            return Err(JournalError::InvalidChangeId);
        }
        let value = |digit: u8| {
            char::from(digit)
                .to_digit(16)
                .and_then(|value| u8::try_from(value).ok())
                .ok_or(JournalError::InvalidChangeId)
        };
        let mut bytes = [0_u8; size_of::<ObjectId>()];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
            // Both digits are below 16, so the byte is at most 255.
            *byte = 16 * value(high)? + value(low)?;
        }
        Ok(Self(ObjectId(bytes)))
    }
}

/// A security identifier in the string form Windows writes (`S-1-5-21-...`).
///
/// The identifier authority and one to fifteen sub-authorities are decimal 32-bit numbers
/// without leading zeros, so equal SIDs are equal strings. Authorities of 2^32 and above, which
/// Windows writes in hexadecimal, belong to no account and are refused.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Sid(String);

impl Sid {
    /// LocalSystem (`S-1-5-18`), the actor of changes the broker makes on its own.
    #[must_use]
    pub fn local_system() -> Self {
        Self(String::from("S-1-5-18"))
    }

    /// The SID in string form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Sid {
    type Err = JournalError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let numbers = text
            .strip_prefix("S-1-")
            .ok_or(JournalError::InvalidSid)?
            .split('-');
        let mut count = 0_usize;
        for number in numbers {
            let canonical = number.bytes().all(|byte| byte.is_ascii_digit())
                && (number == "0" || !number.starts_with('0'))
                && number.parse::<u32>().is_ok();
            if !canonical {
                return Err(JournalError::InvalidSid);
            }
            count += 1;
        }
        // The authority, then one to fifteen sub-authorities (`SID_MAX_SUB_AUTHORITIES`).
        if !(2..=16).contains(&count) {
            return Err(JournalError::InvalidSid);
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who asked for a change: the account and whether its token was elevated (§11.1). Changes
/// the broker makes on its own name [`Sid::local_system`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Actor {
    /// The account.
    pub sid: Sid,
    /// Whether the token was elevated (`TokenElevationTypeFull`).
    pub elevated: bool,
}

/// What made a change (§11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// Installation or upgrade.
    Install,
    /// Telemetry setup (`TelemetrySetup`, `ProtectPath`, honeyfiles).
    Telemetry,
    /// A posture Fix (`ApplyFix`).
    PostureFix,
    /// A response to an alert, chosen by the user or by auto-response.
    Response,
    /// A selftest run.
    Selftest,
}

impl Source {
    /// The stored code.
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Install => 1,
            Self::Telemetry => 2,
            Self::PostureFix => 3,
            Self::Response => 4,
            Self::Selftest => 5,
        }
    }

    /// The source stored as `code`.
    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Install),
            2 => Some(Self::Telemetry),
            3 => Some(Self::PostureFix),
            4 => Some(Self::Response),
            5 => Some(Self::Selftest),
            _ => None,
        }
    }
}

/// How one change is undone, fixed when it is journaled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UndoMethod {
    /// The broker restores the before-state from the backup.
    Automatic,
    /// The user follows manual steps: always for the Defender changes of D13, and for any
    /// change whose before-state was weaker than the Windows default (the general undo rule of
    /// §11.1), so that undo never weakens protection below the default.
    Guide,
    /// The change cannot be undone or left nothing to undo.
    None,
}

impl UndoMethod {
    /// The stored code.
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Automatic => 1,
            Self::Guide => 2,
            Self::None => 3,
        }
    }

    /// The method stored as `code`.
    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Automatic),
            2 => Some(Self::Guide),
            3 => Some(Self::None),
            _ => None,
        }
    }
}

impl fmt::Display for UndoMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Automatic => "automatic",
            Self::Guide => "guide",
            Self::None => "none",
        })
    }
}

impl UndoRule {
    /// Whether a change under this rule may be journaled with `method`.
    #[must_use]
    pub const fn allows(self, method: UndoMethod) -> bool {
        match self {
            Self::Restore => matches!(method, UndoMethod::Automatic | UndoMethod::Guide),
            Self::Uninstall => matches!(method, UndoMethod::Automatic),
            Self::Guide => matches!(method, UndoMethod::Guide),
            Self::Irreversible | Self::Nothing => matches!(method, UndoMethod::None),
        }
    }
}

/// What a change acts on (a registry value, a file, a firewall rule, a process) as redacted
/// text (D14). It is built only through a [`TextRedactor`], so an unredacted path cannot reach
/// the journal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target(String);

impl Target {
    /// Redacts `raw` and keeps at most [`MAX_TARGET_LEN`] bytes of the result.
    #[must_use]
    pub fn new(redactor: &TextRedactor, raw: &str) -> Self {
        Self(bounded(redactor.redact(raw), MAX_TARGET_LEN))
    }

    /// A target read from a sealed entry, whose MAC shows that the broker redacted it.
    pub(crate) const fn from_stored(text: String) -> Self {
        Self(text)
    }

    /// The redacted text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The SHA-256 of a state, as the change's mechanism writes it down: a typed registry value, a
/// security descriptor as SDDL, the bytes of a file, the properties of a firewall rule.
///
/// Undo and reconciliation compare states by digest, so an entry holds no copy of a state; the
/// before-state itself is in the change's backup, and [`Entry::check_backup`] ties the two
/// together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StateDigest([u8; STATE_DIGEST_LEN]);

impl StateDigest {
    /// The digest of `state`.
    #[must_use]
    pub fn of(state: &[u8]) -> Self {
        Self(
            Sha256::new()
                .chain_update(STATE_DOMAIN)
                .chain_update(state)
                .finalize()
                .into(),
        )
    }

    /// A digest read back from storage.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; STATE_DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// The digest's bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; STATE_DIGEST_LEN] {
        self.0
    }
}

/// A state before or after a change: a short redacted description for the user, and the
/// digest that undo and reconciliation compare with the system.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StateRecord {
    display: String,
    digest: StateDigest,
}

impl StateRecord {
    /// Records `state`, as the mechanism writes it down, with `display` describing it; the
    /// description is redacted (D14) and kept to [`MAX_DISPLAY_LEN`] bytes. A before-state must
    /// be written exactly as its backup stores it (see [`Entry::check_backup`]).
    #[must_use]
    pub fn new(redactor: &TextRedactor, display: &str, state: &[u8]) -> Self {
        Self {
            display: bounded(redactor.redact(display), MAX_DISPLAY_LEN),
            digest: StateDigest::of(state),
        }
    }

    /// A record read from a sealed entry.
    pub(crate) const fn from_stored(display: String, digest: StateDigest) -> Self {
        Self { display, digest }
    }

    /// The redacted description.
    #[must_use]
    pub fn display(&self) -> &str {
        &self.display
    }

    /// The state's digest.
    #[must_use]
    pub const fn digest(&self) -> StateDigest {
        self.digest
    }
}

/// Shortens redacted `text` to at most `max` bytes, at a character boundary and marked with an
/// ellipsis. Cutting redacted text can only remove characters, so it reveals nothing.
fn bounded(mut text: String, max: usize) -> String {
    if text.len() > max {
        let end = text.floor_char_boundary(max.saturating_sub(ELLIPSIS.len()));
        text.truncate(end);
        text.push_str(ELLIPSIS);
    }
    text
}

/// What a pending entry is waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Intent {
    /// The change.
    Apply,
    /// Its undo.
    Undo,
}

/// The status of an entry (§11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// Written ahead: the change or its undo was about to start and its outcome is not known
    /// yet. After a crash, the broker settles the entry from the state it finds.
    Pending(Intent),
    /// The after-state was in place when last checked.
    Applied,
    /// Warden restored the before-state.
    Undone,
    /// The change did not take effect: the before-state was still in place.
    Failed,
    /// The state is neither the one Warden set nor, after an undo, the one it restored.
    Drifted,
}

impl Status {
    /// The stored code.
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Pending(Intent::Apply) => 1,
            Self::Pending(Intent::Undo) => 2,
            Self::Applied => 3,
            Self::Undone => 4,
            Self::Failed => 5,
            Self::Drifted => 6,
        }
    }

    /// The status stored as `code`.
    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Pending(Intent::Apply)),
            2 => Some(Self::Pending(Intent::Undo)),
            3 => Some(Self::Applied),
            4 => Some(Self::Undone),
            5 => Some(Self::Failed),
            6 => Some(Self::Drifted),
            _ => None,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pending(Intent::Apply) => "pending",
            Self::Pending(Intent::Undo) => "pending undo",
            Self::Applied => "applied",
            Self::Undone => "undone",
            Self::Failed => "failed",
            Self::Drifted => "drifted",
        })
    }
}

/// Who undoes a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UndoScope {
    /// `warden undo <id>`: this change alone.
    Single,
    /// `RevertAll` at uninstall, which also reverts Warden's own infrastructure.
    Uninstall,
}

/// What [`Entry::begin_undo`] does when the current state is no longer the after-state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OnDrift {
    /// Refuse, so that the user sees both states and chooses.
    Stop,
    /// Restore the before-state all the same: the user chose it after seeing both states.
    Restore,
}

/// The facts of a change, fixed when it is journaled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The change's ID.
    pub id: ChangeId,
    /// The journal's sequence number, which orders `RevertAll`; clock time can go backwards.
    pub sequence: u64,
    /// When the change was journaled, in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// Who asked for it.
    pub actor: Actor,
    /// What made it.
    pub source: Source,
    /// Which change of the catalog it is.
    pub sc: ScId,
    /// What it acts on.
    pub target: Target,
    /// The state before the change.
    pub before: StateRecord,
    /// The state the change sets.
    pub after: StateRecord,
    /// How it is undone.
    pub undo: UndoMethod,
}

impl Change {
    /// Checks the facts that every entry must satisfy.
    fn check(&self) -> Result<(), JournalError> {
        if !self.sc.undo_rule().allows(self.undo) {
            return Err(JournalError::UndoMethodNotAllowed {
                sc: self.sc,
                method: self.undo,
            });
        }
        // Settling compares the observed state with both, so they must differ.
        if self.before.digest == self.after.digest {
            return Err(JournalError::NoChange);
        }
        Ok(())
    }
}

/// A journal entry: a change and its status.
///
/// The broker writes an entry as pending before it acts (write-ahead), acts, reads the state
/// back and settles the entry from what it reads; after a crash it settles the entries left
/// pending in the same way. Every method checks its precondition and leaves the entry
/// unchanged when it returns an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    change: Change,
    status: Status,
}

impl Entry {
    /// Journals `change` before it is applied: the entry starts pending.
    ///
    /// # Errors
    ///
    /// [`JournalError::UndoMethodNotAllowed`] when the SC ID does not allow the undo method,
    /// and [`JournalError::NoChange`] when the before-state and the after-state are the same.
    pub fn begin(change: Change) -> Result<Self, JournalError> {
        change.check()?;
        Ok(Self {
            change,
            status: Status::Pending(Intent::Apply),
        })
    }

    /// An entry read from a sealed record.
    pub(crate) fn from_stored(change: Change, status: Status) -> Result<Self, JournalError> {
        change.check()?;
        Ok(Self { change, status })
    }

    /// The change's ID.
    #[must_use]
    pub const fn id(&self) -> ChangeId {
        self.change.id
    }

    /// The facts of the change.
    #[must_use]
    pub const fn change(&self) -> &Change {
        &self.change
    }

    /// The current status.
    #[must_use]
    pub const fn status(&self) -> Status {
        self.status
    }

    /// Settles a pending entry from the state `observed` now, after the change or its undo
    /// was attempted, or at start-up for an entry that a crash left pending (AC1.11).
    ///
    /// A pending change is applied when the after-state is in place and failed when the
    /// before-state still is; a pending undo is undone when the before-state is back and
    /// applied again when the after-state is still there. Any other state is drift.
    ///
    /// # Errors
    ///
    /// [`JournalError::WrongStatus`] when the entry is not pending.
    pub fn settle(&mut self, observed: StateDigest) -> Result<Status, JournalError> {
        let Status::Pending(intent) = self.status else {
            return Err(JournalError::WrongStatus {
                status: self.status,
            });
        };
        let (before, after) = (self.change.before.digest, self.change.after.digest);
        self.status = match intent {
            Intent::Apply if observed == after => Status::Applied,
            Intent::Apply if observed == before => Status::Failed,
            Intent::Undo if observed == before => Status::Undone,
            Intent::Undo if observed == after => Status::Applied,
            Intent::Apply | Intent::Undo => Status::Drifted,
        };
        Ok(self.status)
    }

    /// Records a periodic check of an applied or drifted change: drifted while the `current`
    /// state is not the after-state, applied again once it is.
    ///
    /// # Errors
    ///
    /// [`JournalError::WrongStatus`] unless the entry is applied or drifted.
    pub fn observe(&mut self, current: StateDigest) -> Result<Status, JournalError> {
        if !matches!(self.status, Status::Applied | Status::Drifted) {
            return Err(JournalError::WrongStatus {
                status: self.status,
            });
        }
        self.status = if current == self.change.after.digest {
            Status::Applied
        } else {
            Status::Drifted
        };
        Ok(self.status)
    }

    /// Starts an automatic undo, write-ahead: the entry becomes a pending undo, the broker
    /// restores the backup (after [`Self::check_backup`]) and then settles the entry.
    ///
    /// The before-state is restored only while the `current` state is still the after-state
    /// (§11.1); otherwise the user sees both states first, and `on_drift` says what they chose.
    ///
    /// # Errors
    ///
    /// [`JournalError::UndoIsGuide`] or [`JournalError::NotReversible`] for changes that Warden
    /// does not undo itself, [`JournalError::UninstallOnly`] for Warden's infrastructure outside
    /// uninstall, [`JournalError::WrongStatus`] unless the entry is applied or drifted, and
    /// [`JournalError::Drifted`] when the state changed and `on_drift` is [`OnDrift::Stop`].
    pub fn begin_undo(
        &mut self,
        current: StateDigest,
        scope: UndoScope,
        on_drift: OnDrift,
    ) -> Result<(), JournalError> {
        match self.change.undo {
            UndoMethod::Automatic => {}
            UndoMethod::Guide => return Err(JournalError::UndoIsGuide),
            UndoMethod::None => return Err(JournalError::NotReversible),
        }
        if scope == UndoScope::Single && self.change.sc.undo_rule() == UndoRule::Uninstall {
            return Err(JournalError::UninstallOnly);
        }
        if !matches!(self.status, Status::Applied | Status::Drifted) {
            return Err(JournalError::WrongStatus {
                status: self.status,
            });
        }
        if current != self.change.after.digest && on_drift == OnDrift::Stop {
            return Err(JournalError::Drifted);
        }
        self.status = Status::Pending(Intent::Undo);
        Ok(())
    }

    /// Checks that `backup`, read from the change's backup directory, is the before-state
    /// recorded when the change was made. The broker restores nothing else, so a backup edited
    /// outside the broker is refused (T23).
    ///
    /// # Errors
    ///
    /// [`JournalError::BackupMismatch`] when it is not.
    pub fn check_backup(&self, backup: &[u8]) -> Result<(), JournalError> {
        if StateDigest::of(backup) == self.change.before.digest {
            Ok(())
        } else {
            Err(JournalError::BackupMismatch)
        }
    }
}
