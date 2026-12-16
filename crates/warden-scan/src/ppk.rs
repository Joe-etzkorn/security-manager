//! Private keys in PuTTY's key files (`.ppk`), in which PuTTY, PuTTYgen, WinSCP and FileZilla keep
//! SSH keys on Windows (UT-DET-ppk, `THREAT_MODEL.md` T13).
//!
//! A key file is text: a first line `PuTTY-User-Key-File-` with the version of the format and the
//! key's algorithm, then `Encryption`, `Comment`, the public key in lines of base64 after
//! `Public-Lines`, the parameters of Argon2 for an encrypted key of version 3, the private part in
//! lines of base64 after `Private-Lines`, and `Private-MAC`. [`find`] reports the files that hold a
//! private key, their version and whether a passphrase encrypts the key: anyone who copies a key
//! that is not encrypted can use it at once, and passphrases for an encrypted key of version 2 can
//! be tried fast, since that version hashes the passphrase with SHA-1, without salt or iterations.
//!
//! A finding holds the version, whether the key is encrypted and the place of the file's text,
//! never a character of the key.
//!
//! # Reading
//!
//! The lines are read as PuTTY 0.81 reads them (`ppk_load_s` in `sshpubk.c`): in order, each header
//! named exactly and followed by a colon; `Encryption` is `none` or `aes256-cbc`; each count of
//! lines is below PuTTY's limit of 5461 and matches the lines of base64 that follow, each of at
//! most 64 characters in groups of four; the public key names the algorithm of the first line; the
//! private part holds at least one byte, a multiple of 16 when encrypted; and the MAC has the 40
//! or 64 hexadecimal digits of HMAC-SHA-1 or HMAC-SHA-256. A line ends at a line feed or a carriage
//! return, and one more of either right after it belongs to the same break, as in PuTTY.
//!
//! Some files PuTTY would refuse still hold a key that a copier can read, so the detector is more
//! lenient: lines may be indented and end with spaces or tabs, and a header's colon may be
//! followed by any number of them, none included, so that a file in a YAML block or one an editor
//! trimmed reads like the file PuTTYgen wrote; and the MAC is not checked against the key.
//!
//! A key file kept in a string has its line breaks escaped. When the first line ends with an
//! escape, the escapes of strings are resolved from there on, as [`crate::pem`] resolves them
//! (`\n`, `\r\n`, `\t`, `\/`, `\u002B`); otherwise the file is read as it is, so that the
//! backslashes of a comment that names a Windows path are its own.
//!
//! # Limits
//!
//! Not found (`THREAT_MODEL.md` §15.1, G26): files whose lines were joined or carry a prefix, such
//! as a comment's `#`; files of version 1, which no released PuTTY wrote; files kept in a string
//! whose comment holds a backslash that reads as an escaped line break, as in `C:\new`; counts and
//! parameters written with a sign, which PuTTY reads and no writer writes; and SSH-1 keys, whose
//! files are binary. Test keys that projects publish in their sources are reported like any key,
//! since anyone can use them (`THREAT_MODEL.md` §15.2).
//!
//! # Memory
//!
//! The text belongs to the caller. The detector decodes only the start of the public key, the name
//! of its algorithm, and wipes it; it counts the characters of the private part without decoding
//! any of them.

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use core::iter::Peekable;

use crate::base64::{Bytes, is_data};
use crate::location::{Location, Positions};
use crate::units::{Units, plain, units};

/// What the first line of a key file starts with, before the version of the format.
const MAGIC: &str = "PuTTY-User-Key-File-";

/// Most characters the name of an algorithm may have. PuTTY's longest,
/// `ecdsa-sha2-nistp256-cert-v01@openssh.com`, has 40.
const NAME_CHARACTERS: usize = 64;

/// The limit on a count of lines: PuTTY's `MAX_KEY_BLOB_LINES`, 256 KiB of key in lines of 48
/// bytes. A count must be below it.
const LINES_LIMIT: u64 = 5461;

/// Most characters a line of base64 may have, as PuTTY reads it.
const LINE_CHARACTERS: usize = 64;

/// The block of AES, which the private part of an encrypted key fills.
const AES_BLOCK: usize = 16;

/// The values of `Encryption`, and whether each encrypts the key.
const ENCRYPTIONS: [(&str, bool); 2] = [("none", false), ("aes256-cbc", true)];

/// The values of `Key-Derivation`: the flavours of Argon2.
const FLAVOURS: [&str; 3] = ["Argon2d", "Argon2i", "Argon2id"];

/// The headers of the numeric parameters of Argon2, in their order.
const ARGON2: [&str; 3] = ["Argon2-Memory", "Argon2-Passes", "Argon2-Parallelism"];

/// A PuTTY private key found in a text. It holds the version of the key file, whether the key is
/// encrypted and the place of the file's text, never a character of the key, so it can be logged
/// and reported as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    /// The version of PuTTY's format the key file is written in.
    pub version: Version,
    /// Whether a passphrase encrypts the key.
    pub encrypted: bool,
    /// From the first letter of the key file to the last digit of its MAC.
    pub location: Location,
}

/// The versions of PuTTY's format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// Version 2, written by PuTTY 0.52 to 0.74. The cipher key of an encrypted key is two SHA-1
    /// hashes of the passphrase, without salt or iterations, so a copier can try passphrases about
    /// as fast as SHA-1 runs: saving the key again with PuTTYgen 0.75 or later moves it to
    /// version 3.
    Two,
    /// Version 3, written by PuTTY 0.75 and later. The cipher key of an encrypted key is derived
    /// from the passphrase with Argon2, under a salt and the parameters the file names.
    Three,
}

/// Every PuTTY private key in `text`, in text order. The keys do not overlap.
#[must_use]
pub fn find(text: &str) -> Vec<Key> {
    let mut keys = Vec::new();
    let mut positions = Positions::new(text);
    let mut from = 0;
    while let Some(start) = text
        .get(from..)
        .and_then(|rest| rest.find(MAGIC))
        .map(|found| from + found)
    {
        if let Some((version, encrypted, end)) = file(text, start) {
            keys.push(Key {
                version,
                encrypted,
                location: Location {
                    start,
                    end,
                    first: positions.of(start),
                    // The file ends with a hexadecimal digit, ASCII even when escaped.
                    last: positions.of(end - 1),
                },
            });
            from = end;
        } else {
            from = start + MAGIC.len();
        }
    }
    keys
}

/// The key file that starts at byte `start` of `text`, at a [`MAGIC`], when it holds a private key:
/// its version, whether the key is encrypted, and the byte offset just past the last digit of its
/// MAC.
fn file(text: &str, start: usize) -> Option<(Version, bool, usize)> {
    let mut reader = Reader {
        units: plain(text, start + MAGIC.len()).peekable(),
    };
    let version = match reader.units.next()?.char {
        '2' => Version::Two,
        '3' => Version::Three,
        _ => return None,
    };
    reader.colon()?;
    let mut name = [0_u8; NAME_CHARACTERS];
    let mut name_len = 0;
    while let Some(unit) = reader.units.next_if(|unit| is_name(unit.char)) {
        *name.get_mut(name_len)? = u8::try_from(unit.char).ok()?;
        name_len += 1;
    }
    if name_len == 0 {
        return None;
    }
    reader.blanks();
    // A key file kept in a string has its line breaks escaped. The first one says how the rest is
    // read: with the escapes of strings resolved, or as it is, so that the backslashes of a file,
    // as in a comment that names a Windows path, are its own.
    let next = *reader.units.peek()?;
    let escaped = next.char == '\\';
    let read = |offset| {
        if escaped {
            units(text, offset)
        } else {
            plain(text, offset)
        }
    };
    reader.units = read(next.at).peekable();
    reader.end()?;
    reader.header("Encryption")?;
    let &(_, encrypted) = ENCRYPTIONS.get(reader.one_of(ENCRYPTIONS.map(|(word, _)| word))?)?;
    reader.header("Comment")?;
    reader.comment()?;
    reader.header("Public-Lines")?;
    let lines = reader.count()?;
    let (public_start, public_len) = reader.blob(lines)?;
    if version == Version::Three && encrypted {
        reader.header("Key-Derivation")?;
        reader.one_of(FLAVOURS)?;
        for parameter in ARGON2 {
            reader.header(parameter)?;
            if reader.number()? > u64::from(u32::MAX) {
                return None;
            }
            reader.end()?;
        }
        reader.header("Argon2-Salt")?;
        // Pairs of digits, any number of them: PuTTYgen writes 16 bytes.
        if !reader.hex().is_multiple_of(2) {
            return None;
        }
        reader.end()?;
    }
    reader.header("Private-Lines")?;
    let lines = reader.count()?;
    let (_, private_len) = reader.blob(lines)?;
    if private_len == 0 || (encrypted && !private_len.is_multiple_of(AES_BLOCK)) {
        return None;
    }
    reader.header("Private-MAC")?;
    let digits = match version {
        Version::Two => 40,
        Version::Three => 64,
    };
    if reader.hex() != digits {
        return None;
    }
    let end = match reader.units.peek() {
        Some(unit) if unit.char.is_ascii_alphanumeric() => return None,
        Some(unit) => unit.at,
        None => text.len(),
    };
    // The public key opens with the name of its algorithm, as an SSH string: a big-endian 32-bit
    // length and the name.
    let mut public = Bytes::new(read(public_start), public_len);
    if usize::try_from(public.u32(0)?).ok()? != name_len {
        return None;
    }
    for (index, &expected) in name.iter().take(name_len).enumerate() {
        if public.byte(4 + index)? != expected {
            return None;
        }
    }
    Some((version, encrypted, end))
}

/// Whether `c` may be in the name of an algorithm, as in `ssh-ed25519` or
/// `ssh-rsa-cert-v01@openssh.com`.
const fn is_name(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '@')
}

/// Whether `c` ends a line.
const fn is_break(c: char) -> bool {
    matches!(c, '\n' | '\r')
}

/// A reader of the lines of a key file, over the units of its text.
#[derive(Clone)]
struct Reader<'t> {
    /// The units after what has been read.
    units: Peekable<Units<'t>>,
}

impl Reader<'_> {
    /// Passes over spaces and tabs.
    fn blanks(&mut self) {
        while self
            .units
            .next_if(|unit| matches!(unit.char, ' ' | '\t'))
            .is_some()
        {}
    }

    /// Reads `word`, character for character.
    fn word(&mut self, word: &str) -> Option<()> {
        for expected in word.chars() {
            self.units.next_if(|unit| unit.char == expected)?;
        }
        Some(())
    }

    /// Reads a colon and the spaces and tabs after it.
    fn colon(&mut self) -> Option<()> {
        self.word(":")?;
        self.blanks();
        Some(())
    }

    /// Reads the start of the line of header `name`, up to its value.
    fn header(&mut self, name: &str) -> Option<()> {
        self.blanks();
        self.word(name)?;
        self.colon()
    }

    /// Reads the end of a line: spaces and tabs, then a line break, which takes one more line feed
    /// or carriage return right after it, as PuTTY reads it.
    fn end(&mut self) -> Option<()> {
        self.blanks();
        self.units.next_if(|unit| is_break(unit.char))?;
        self.units.next_if(|unit| is_break(unit.char));
        Some(())
    }

    /// Reads a value that is one of `words`, and the end of its line: the index of the word.
    fn one_of<const N: usize>(&mut self, words: [&str; N]) -> Option<usize> {
        words.iter().position(|word| {
            let mut attempt = self.clone();
            let read = attempt.word(word).and_then(|()| attempt.end()).is_some();
            if read {
                *self = attempt;
            }
            read
        })
    }

    /// Reads a comment, any characters up to the end of the line, and the end.
    fn comment(&mut self) -> Option<()> {
        while self.units.next_if(|unit| !is_break(unit.char)).is_some() {}
        self.end()
    }

    /// Reads a number of decimal digits, leading zeros included. `None` for no digit, and for a
    /// number past `u64`, which no count or parameter of PuTTY's may reach.
    fn number(&mut self) -> Option<u64> {
        let mut value = None;
        while let Some(digit) = self.units.next_if(|unit| unit.char.is_ascii_digit()) {
            value = Some(
                value
                    .unwrap_or(0_u64)
                    .checked_mul(10)?
                    .checked_add(u64::from(digit.char.to_digit(10)?))?,
            );
        }
        value
    }

    /// Reads a count of lines and the end of its line.
    fn count(&mut self) -> Option<usize> {
        let count = self.number().filter(|&count| count < LINES_LIMIT)?;
        self.end()?;
        usize::try_from(count).ok()
    }

    /// Reads hexadecimal digits: how many there are.
    fn hex(&mut self) -> usize {
        let mut digits = 0;
        while self
            .units
            .next_if(|unit| unit.char.is_ascii_hexdigit())
            .is_some()
        {
            digits += 1;
        }
        digits
    }

    /// Reads `lines` lines of base64: the byte offset where the first starts, past its indentation,
    /// and the bytes they hold. `None` for no line, since every part of a key holds a byte.
    fn blob(&mut self, lines: usize) -> Option<(usize, usize)> {
        let mut start = None;
        let mut bytes = 0_usize;
        for _ in 0..lines {
            self.blanks();
            start = start.or_else(|| self.units.peek().map(|unit| unit.at));
            bytes += self.line()?;
            self.end()?;
        }
        Some((start?, bytes))
    }

    /// Reads the characters of a line of base64 as PuTTY decodes it: at most 64, in groups of four,
    /// each holding three bytes, or two or one when it ends with one or two `=`. The bytes the line
    /// holds.
    fn line(&mut self) -> Option<usize> {
        let mut characters = 0_usize;
        let mut bytes = 0_usize;
        let mut padding = 0_usize;
        while let Some(unit) = self
            .units
            .next_if(|unit| is_data(unit.char) || unit.char == '=')
        {
            let slot = characters % 4;
            if unit.char == '=' {
                // The first two characters of a group are data, and `=` fills its end.
                if slot < 2 {
                    return None;
                }
                padding += 1;
            } else if padding > 0 {
                return None;
            }
            characters += 1;
            if characters > LINE_CHARACTERS {
                return None;
            }
            if slot == 3 {
                bytes += 3 - padding;
                padding = 0;
            }
        }
        characters.is_multiple_of(4).then_some(bytes)
    }
}
