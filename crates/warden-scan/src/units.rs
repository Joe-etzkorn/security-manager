//! The characters of a text as a reader of a string sees them, or as they are. A key kept in a
//! string has its line breaks escaped, and the detectors that read such keys read the characters
//! the escapes stand for ([`units`]). A detector that can tell a key file from a string reads the
//! characters of a file as they are, its backslashes its own ([`plain`]).

#[cfg(test)]
mod tests;

/// Most backslashes an escape may have: room for a text quoted three times over (`\\\\n`). A
/// longer run is no escape, and reading it as one unit would let a single unit run on.
const SLASHES: usize = 8;

/// A character of a text once escapes are resolved, and where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Unit {
    /// The character. An escape gives the character it stands for, or `\` when it stands for none
    /// that a key holds.
    pub(crate) char: char,
    /// Byte offset of its first byte in the text: the first backslash of an escape.
    pub(crate) at: usize,
}

/// The units of a text, from [`units`] or [`plain`].
#[derive(Clone)]
pub(crate) struct Units<'t> {
    /// The text.
    text: &'t str,
    /// Byte offset of the next unit.
    offset: usize,
    /// Whether escapes are resolved: `false` for the characters as they are.
    escapes: bool,
}

/// The units of `text` from byte `offset`, a character boundary.
///
/// A key kept in a string has its line breaks escaped, and some writers escape more of it:
///
/// - `\n`, `\r` and `\t` are a line feed, a carriage return and a tab, in every string syntax.
/// - `\/` is `/`, as PHP's `json_encode` writes it.
/// - `\u` and four hexadecimal digits are that character, as .NET writes `+` (`\u002B`).
///
/// One to [`SLASHES`] backslashes start an escape, so a key quoted twice, as a JSON text in a
/// JSON string holds it (`\\n`), reads as one quoted once. Any other escape gives `\`, which no
/// key holds.
pub(crate) const fn units(text: &str, offset: usize) -> Units<'_> {
    Units {
        text,
        offset,
        escapes: true,
    }
}

/// The characters of `text` from byte `offset`, a character boundary, each a unit as it is: the
/// units of a key file that is not kept in a string, whose backslashes are its own, as in a
/// Windows path.
pub(crate) const fn plain(text: &str, offset: usize) -> Units<'_> {
    Units {
        text,
        offset,
        escapes: false,
    }
}

impl Iterator for Units<'_> {
    type Item = Unit;

    fn next(&mut self) -> Option<Unit> {
        let rest = self.text.get(self.offset..)?;
        let c = rest.chars().next()?;
        let at = self.offset;
        if c != '\\' || !self.escapes {
            self.offset += c.len_utf8();
            return Some(Unit { char: c, at });
        }
        let slashes = rest
            .bytes()
            .take(SLASHES + 1)
            .take_while(|&b| b == b'\\')
            .count();
        // Backslashes take a byte each, so `slashes` is a character boundary.
        let escaped = rest
            .get(slashes..)
            .filter(|_| slashes <= SLASHES)
            .and_then(escape);
        let (char, len) = escaped.unwrap_or(('\\', 0));
        self.offset += slashes + len;
        Some(Unit { char, at })
    }
}

/// The character that the escape whose backslashes `escaped` follows stands for, and the bytes it
/// takes after them.
fn escape(escaped: &str) -> Option<(char, usize)> {
    match escaped.as_bytes() {
        [b'n', ..] => Some(('\n', 1)),
        [b'r', ..] => Some(('\r', 1)),
        [b't', ..] => Some(('\t', 1)),
        [b'/', ..] => Some(('/', 1)),
        [b'u', ..] => {
            let digits = escaped.get(1..5)?;
            // `from_str_radix` would take a sign too.
            if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
                return None;
            }
            let value = u32::from_str_radix(digits, 16).ok()?;
            Some((char::from_u32(value)?, 5))
        }
        _ => None,
    }
}

/// Whether `c` separates the characters of a key's text: a space, a tab or a line break.
pub(crate) const fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}
