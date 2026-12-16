//! The text of a PEM block as a reader of the block sees it: its characters once the escapes of a
//! string are resolved, its base64 text, and the bytes that text encodes, decoded only where they
//! are asked for.

#[cfg(test)]
mod tests;

use zeroize::Zeroizing;

/// Most backslashes an escape may have: room for a block quoted three times over (`\\\\n`). A
/// longer run is no escape, and reading it as one unit would let a single unit run on.
const SLASHES: usize = 8;

/// A character of a text once escapes are resolved, and where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Unit {
    /// The character. An escape gives the character it stands for, or `\` when it stands for none
    /// that a block holds.
    pub(super) char: char,
    /// Byte offset of its first byte in the text: the first backslash of an escape.
    pub(super) at: usize,
}

/// The units of a text, from [`units`].
#[derive(Clone)]
pub(super) struct Units<'t> {
    /// The text.
    text: &'t str,
    /// Byte offset of the next unit.
    offset: usize,
}

/// The units of `text` from byte `offset`, a character boundary.
///
/// A block kept in a string has its line breaks escaped, and some writers escape more of it:
///
/// - `\n`, `\r` and `\t` are a line feed, a carriage return and a tab, in every string syntax.
/// - `\/` is `/`, as PHP's `json_encode` writes it.
/// - `\u` and four hexadecimal digits are that character, as .NET writes `+` (`\u002B`).
///
/// One to [`SLASHES`] backslashes start an escape, so a block quoted twice, as a JSON text in a
/// JSON string holds it (`\\n`), reads as one quoted once. Any other escape gives `\`, which no
/// block holds.
pub(super) const fn units(text: &str, offset: usize) -> Units<'_> {
    Units { text, offset }
}

impl Iterator for Units<'_> {
    type Item = Unit;

    fn next(&mut self) -> Option<Unit> {
        let rest = self.text.get(self.offset..)?;
        let c = rest.chars().next()?;
        let at = self.offset;
        if c != '\\' {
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

/// Whether `c` separates the characters of a block: a space, a tab or a line break.
pub(super) const fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Whether `c` is a character of base64, padding aside.
const fn is_data(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/'
}

/// The value of `c`, a character of base64.
const fn sextet(c: char) -> u32 {
    match c {
        'A'..='Z' => c as u32 - 'A' as u32,
        'a'..='z' => c as u32 - 'a' as u32 + 26,
        '0'..='9' => c as u32 - '0' as u32 + 52,
        '+' => 62,
        _ => 63,
    }
}

/// The base64 text of a block, from its first unit to the `-` that ends it.
pub(super) struct Body<'t> {
    /// The text the block is in.
    text: &'t str,
    /// Byte offset of the body's first unit.
    start: usize,
    /// Byte offset of the `-` after the body: the start of the block's end boundary when the block
    /// is whole.
    pub(super) end: usize,
    /// Base64 characters in the body, padding aside.
    sextets: usize,
}

impl<'t> Body<'t> {
    /// The body that starts at byte `start` of `text`: base64 characters and then at most two `=`,
    /// with spaces, tabs and line breaks anywhere, up to a `-`. `None` when another unit comes
    /// first or the text ends, and when the characters are not a whole number of bytes: one past a
    /// multiple of four, or padding that does not complete a group of four.
    pub(super) fn read(text: &'t str, start: usize) -> Option<Self> {
        let mut sextets = 0_usize;
        let mut padding = 0_usize;
        for unit in units(text, start) {
            match unit.char {
                c if padding == 0 && is_data(c) => sextets += 1,
                '=' if padding < 2 => padding += 1,
                '-' => {
                    let whole =
                        sextets % 4 != 1 && (padding == 0 || (sextets + padding).is_multiple_of(4));
                    return whole.then_some(Self {
                        text,
                        start,
                        end: unit.at,
                        sextets,
                    });
                }
                c if is_space(c) => {}
                _ => return None,
            }
        }
        None
    }

    /// The number of bytes the body encodes.
    pub(super) const fn len(&self) -> usize {
        self.sextets / 4 * 3 + (self.sextets % 4).saturating_sub(1)
    }

    /// A reader of the bytes the body encodes.
    pub(super) fn bytes(&self) -> Bytes<'t> {
        Bytes {
            units: units(self.text, self.start),
            next: 0,
            group: None,
            held: Zeroizing::new([0; 3]),
            len: 0,
        }
    }
}

/// The bytes a body encodes, decoded a group of three at a time, only for the groups asked for,
/// in increasing order. The groups before one asked for are passed over without being decoded.
pub(super) struct Bytes<'t> {
    /// The body's units after the groups passed over or decoded.
    units: Units<'t>,
    /// Index of the group those units start.
    next: usize,
    /// Index of the group last decoded.
    group: Option<usize>,
    /// The bytes of that group. Wiped when it is dropped.
    held: Zeroizing<[u8; 3]>,
    /// How many of them the body holds: fewer than three in its last group.
    len: usize,
}

impl Bytes<'_> {
    /// The byte at `index`: `None` past the end of the body, or in a group before the last one
    /// decoded.
    pub(super) fn byte(&mut self, index: usize) -> Option<u8> {
        let group = index / 3;
        if self.group != Some(group) {
            self.decode(group)?;
        }
        let within = index % 3;
        if within < self.len {
            self.held.get(within).copied()
        } else {
            None
        }
    }

    /// The big-endian 32-bit number in the four bytes from `index`.
    pub(super) fn u32(&mut self, index: usize) -> Option<u32> {
        let mut number = 0_u32;
        for offset in 0..4 {
            number = (number << 8) | u32::from(self.byte(index.checked_add(offset)?)?);
        }
        Some(number)
    }

    /// Decodes group `group`, after passing over the groups before it. A group past the end of
    /// the body leaves the reader as it was.
    fn decode(&mut self, group: usize) -> Option<()> {
        let passed = group.checked_sub(self.next)?;
        let mut units = self.units.clone();
        for _ in 0..passed.checked_mul(4)? {
            data(&mut units)?;
        }
        // Wiped when it goes out of scope: it holds the group.
        let mut bits = Zeroizing::new(0_u32);
        let mut count = 0_usize;
        while count < 4 {
            let Some(c) = data(&mut units) else {
                break;
            };
            *bits = (*bits << 6) | sextet(c);
            count += 1;
        }
        // Four characters hold three bytes; the last group of a body may hold two or one, as a
        // body has no group of a single character (`Body::read`). No character: past the end.
        let len = count.checked_sub(1)?;
        for _ in count..4 {
            *bits <<= 6;
        }
        let [_, first, second, third] = bits.to_be_bytes();
        *self.held = [first, second, third];
        self.units = units;
        self.next = group + 1;
        self.group = Some(group);
        self.len = len;
        Some(())
    }
}

/// The next base64 character of a body's `units`, past spaces, tabs and line breaks: `None` at its
/// padding or end.
fn data(units: &mut Units<'_>) -> Option<char> {
    units
        .map(|unit| unit.char)
        .find(|&c| !is_space(c))
        .filter(|&c| is_data(c))
}
