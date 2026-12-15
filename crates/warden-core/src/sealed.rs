//! Sealed files (`THREAT_MODEL.md` §4.7): the machine configuration, the allowlist and each
//! user's security settings carry an HMAC-SHA256 seal made with the integrity key, which only
//! SYSTEM can read. Only a process that can read the key can make a seal, so any other change
//! breaks it: R27 reports it, and the broker keeps the last copy that verified (T23).
//!
//! A sealed file is UTF-8 text: a seal line, a line feed, then the body.
//!
//! ```text
//! #warden-seal v1 <generation> <tag>
//! <body>
//! ```
//!
//! `<generation>` is a decimal number that the broker raises by one at every write. `<tag>` is
//! 64 lower-case hexadecimal digits: the HMAC-SHA256 of `warden.sealed.file.v1`, a NUL byte, the
//! label of the file's [`Purpose`], a NUL byte, the generation as 8 bytes big-endian, and the
//! body. The seal line starts with `#`, which begins a comment in TOML, so the file still reads
//! as TOML in an editor; Warden parses only the body, and only after the seal verifies.
//!
//! Security decisions made here:
//!
//! - **The purpose is sealed.** A body sealed as the configuration fails as the allowlist, and
//!   one user's settings fail as another user's.
//! - **The generation is sealed.** The broker refuses a file older than the copy it holds, so a
//!   file put back while the broker runs is reported, not applied.
//! - **One spelling.** The seal line has one valid form: single spaces, decimal numbers without
//!   leading zeros, lower-case hexadecimal, no carriage return. Every other form is refused, so
//!   for given content exactly one file opens.
//! - **The tag first.** Nothing in the body is read, not even whether it is UTF-8, before its tag
//!   verifies, and the comparison takes constant time.
//! - **Bounded.** A file longer than [`MAX_SEALED_LEN`] is refused before anything else.

#[cfg(test)]
mod tests;

use core::fmt::{self, Write as _};

use crate::integrity::{IntegrityKey, TAG_LEN};
use crate::journal::Sid;

/// Version of the seal line and of the message its tag covers.
pub const FORMAT_VERSION: u16 = 1;

/// Longest sealed file, seal line included: 1 MiB, far more than any configuration or allowlist
/// needs.
pub const MAX_SEALED_LEN: usize = 1 << 20;

/// First word of the seal line.
const SEAL_MARK: &str = "#warden-seal";

/// Prefix of every message a seal covers. The integrity key also seals the change journal, whose
/// messages start with `warden.journal.entry.v1` and a NUL byte, so neither passes for the other.
const MAC_DOMAIN: &[u8] = b"warden.sealed.file.v1\0";

/// What a sealed file is for. Its label is part of the message the tag covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose<'a> {
    /// `warden.toml`, the machine configuration. Label `config`.
    Config,
    /// `allowlist.toml` (`THREAT_MODEL.md` §7.3). Label `allowlist`.
    Allowlist,
    /// The security settings of one user (`THREAT_MODEL.md` §4.6). Label `user:` and the user's
    /// SID.
    UserSettings(&'a Sid),
}

impl<'a> Purpose<'a> {
    /// The label in two parts: the kind of file and, for a user's settings, the SID. Neither part
    /// holds a NUL byte, which ends the label in the message: a canonical SID is digits, dashes
    /// and `S`.
    fn label(self) -> [&'a str; 2] {
        match self {
            Self::Config => ["config", ""],
            Self::Allowlist => ["allowlist", ""],
            Self::UserSettings(sid) => ["user:", sid.as_str()],
        }
    }
}

/// A sealed file whose seal verified.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Opened<'a> {
    /// The generation it was sealed with.
    pub generation: u64,
    /// The body, exactly as sealed.
    pub body: &'a str,
}

/// Shows the generation and the length of the body, never the body: file contents stay out of
/// logs (CLAUDE.md §3).
impl fmt::Debug for Opened<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("generation", &self.generation)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Why a file could not be sealed or opened.
///
/// None of them carries any part of the file other than a format version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SealError {
    /// The file would be, or is, longer than [`MAX_SEALED_LEN`].
    TooLarge,
    /// The file does not start with a seal line.
    NotSealed,
    /// The seal line is not in its one valid form, or no line feed ends it.
    MalformedSeal,
    /// The seal line is of a format version this build does not read.
    UnsupportedVersion {
        /// The version in the seal line.
        version: u16,
    },
    /// The tag does not verify: the file was changed, or sealed for another purpose or with
    /// another key.
    Mismatch,
    /// The tag verified but the body is not UTF-8, which only a holder of the key can produce.
    NotText,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "a sealed file is at most {MAX_SEALED_LEN} bytes"),
            Self::NotSealed => f.write_str("the file does not start with a seal line"),
            Self::MalformedSeal => f.write_str("the seal line is malformed"),
            Self::UnsupportedVersion { version } => {
                write!(f, "seal format version {version} is not supported")
            }
            Self::Mismatch => f.write_str("a sealed file failed its integrity check"),
            Self::NotText => f.write_str("a sealed body is not UTF-8 text"),
        }
    }
}

impl std::error::Error for SealError {}

/// Seals `body` for `purpose` as generation `generation` and returns the whole file.
///
/// # Errors
///
/// [`SealError::TooLarge`] when the file would be longer than [`MAX_SEALED_LEN`].
pub fn seal(
    key: &IntegrityKey,
    purpose: Purpose<'_>,
    generation: u64,
    body: &str,
) -> Result<String, SealError> {
    let head = format!("{SEAL_MARK} v{FORMAT_VERSION} {generation} ");
    // The tag in hexadecimal and a line feed complete the seal line. The sum cannot overflow: a
    // `str` holds at most `isize::MAX` bytes.
    if head.len() + 2 * TAG_LEN + 1 + body.len() > MAX_SEALED_LEN {
        return Err(SealError::TooLarge);
    }
    let tag = hex(&key.tag(&message(purpose, generation, body.as_bytes())));
    Ok([head.as_str(), tag.as_str(), "\n", body].concat())
}

/// Opens a sealed file: checks its length and its seal line, verifies its tag for `purpose`, and
/// only then reads its body.
///
/// # Errors
///
/// The [`SealError`] of the first of these checks that the file fails.
pub fn open<'a>(
    key: &IntegrityKey,
    purpose: Purpose<'_>,
    file: &'a [u8],
) -> Result<Opened<'a>, SealError> {
    if file.len() > MAX_SEALED_LEN {
        return Err(SealError::TooLarge);
    }
    // The seal line, and everything after its line feed if there is one. `splitn` always yields
    // a first part, empty for an empty file.
    let mut parts = file.splitn(2, |byte| *byte == b'\n');
    let line = parts.next().unwrap_or_default();
    let body = parts.next();
    let mut words = line.split(|byte| *byte == b' ');
    if words.next() != Some(SEAL_MARK.as_bytes()) {
        return Err(SealError::NotSealed);
    }
    let version = words
        .next()
        .and_then(|word| word.strip_prefix(b"v"))
        .and_then(decimal)
        .and_then(|version| u16::try_from(version).ok())
        .ok_or(SealError::MalformedSeal)?;
    if version != FORMAT_VERSION {
        return Err(SealError::UnsupportedVersion { version });
    }
    let generation = words
        .next()
        .and_then(decimal)
        .ok_or(SealError::MalformedSeal)?;
    let tag = words
        .next()
        .and_then(unhex)
        .ok_or(SealError::MalformedSeal)?;
    // Nothing may follow the tag, and a line feed must end the seal line.
    let (None, Some(body)) = (words.next(), body) else {
        return Err(SealError::MalformedSeal);
    };
    if !key.verify(&message(purpose, generation, body), &tag) {
        return Err(SealError::Mismatch);
    }
    let body = core::str::from_utf8(body).map_err(|_| SealError::NotText)?;
    Ok(Opened { generation, body })
}

/// The message a tag covers.
fn message(purpose: Purpose<'_>, generation: u64, body: &[u8]) -> Vec<u8> {
    let [kind, sid] = purpose.label();
    let generation = generation.to_be_bytes();
    let parts: [&[u8]; 6] = [
        MAC_DOMAIN,
        kind.as_bytes(),
        sid.as_bytes(),
        b"\0",
        &generation,
        body,
    ];
    parts.concat()
}

/// A decimal number in its one spelling: ASCII digits only, without a sign or a leading zero.
fn decimal(word: &[u8]) -> Option<u64> {
    let canonical =
        word.iter().all(u8::is_ascii_digit) && (word == b"0" || !word.starts_with(b"0"));
    if !canonical {
        return None;
    }
    // ASCII digits are UTF-8, and `parse` refuses an empty word and a number above `u64::MAX`.
    core::str::from_utf8(word).ok()?.parse().ok()
}

/// A tag in lower-case hexadecimal.
fn hex(tag: &[u8; TAG_LEN]) -> String {
    let mut text = String::new();
    for byte in tag {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// A tag in its one spelling: exactly 64 lower-case hexadecimal digits.
fn unhex(word: &[u8]) -> Option<[u8; TAG_LEN]> {
    if word.len() != 2 * TAG_LEN {
        return None;
    }
    let mut tag = [0; TAG_LEN];
    for (byte, [high, low]) in tag.iter_mut().zip(word.as_chunks::<2>().0) {
        *byte = nibble(*high)? * 16 + nibble(*low)?;
    }
    Some(tag)
}

/// The value of a lower-case hexadecimal digit.
const fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}
