//! Base64 text read in place: the characters of base64, and the bytes they encode, decoded a group
//! of three at a time and only for the groups a detector asks for.

#[cfg(test)]
mod tests;

use zeroize::Zeroizing;

use crate::units::{Units, is_space};

/// Whether `c` is a character of base64, padding aside.
pub(crate) const fn is_data(c: char) -> bool {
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

/// The bytes that base64 characters encode, decoded a group of three at a time, only for the groups
/// asked for, in increasing order. The groups before one asked for are passed over without being
/// decoded.
pub(crate) struct Bytes<'t> {
    /// The units after the groups passed over or decoded.
    units: Units<'t>,
    /// How many bytes the characters encode: the reader decodes none past them.
    total: usize,
    /// Index of the group those units start.
    next: usize,
    /// Index of the group last decoded.
    group: Option<usize>,
    /// The bytes of that group. Wiped when it is dropped.
    held: Zeroizing<[u8; 3]>,
    /// How many of them the characters encode: fewer than three in their last group.
    len: usize,
}

impl<'t> Bytes<'t> {
    /// The `total` bytes that the base64 characters from the start of `units` encode, with spaces,
    /// tabs and line breaks anywhere among them. The caller counts the bytes, and the reader
    /// decodes none past them, whatever characters follow.
    pub(crate) fn new(units: Units<'t>, total: usize) -> Self {
        Self {
            units,
            total,
            next: 0,
            group: None,
            held: Zeroizing::new([0; 3]),
            len: 0,
        }
    }
}

impl Bytes<'_> {
    /// The byte at `index`: `None` past the bytes the characters encode, or in a group before the
    /// last one decoded.
    pub(crate) fn byte(&mut self, index: usize) -> Option<u8> {
        if index >= self.total {
            return None;
        }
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
    pub(crate) fn u32(&mut self, index: usize) -> Option<u32> {
        let mut number = 0_u32;
        for offset in 0..4 {
            number = (number << 8) | u32::from(self.byte(index.checked_add(offset)?)?);
        }
        Some(number)
    }

    /// Decodes group `group`, after passing over the groups before it. A group past the end of
    /// the characters leaves the reader as it was.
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
        // Four characters hold three bytes, and the last group may hold two or one: a single
        // character holds no whole byte, and no character is past the end.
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

/// The next base64 character of `units`, past spaces, tabs and line breaks: `None` at padding, at
/// any other character and at the end.
fn data(units: &mut Units<'_>) -> Option<char> {
    units
        .map(|unit| unit.char)
        .find(|&c| !is_space(c))
        .filter(|&c| is_data(c))
}
