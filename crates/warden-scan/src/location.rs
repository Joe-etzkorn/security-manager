//! Where a finding is in the text it was found in, and the lines of a text.

#[cfg(test)]
mod tests;

/// A character position in a text: line and column, both counted from 1.
///
/// A line ends at a line feed, a carriage return, or a carriage return followed by a line feed.
/// A column counts Unicode scalar values, so every character is one column whatever its script or
/// its length in bytes (SARIF `columnKind` `unicodeCodePoints`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Position {
    /// Line, from 1.
    pub line: usize,
    /// Column, from 1.
    pub column: usize,
}

/// Where a finding is in the text it was found in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Location {
    /// Byte offset of the finding's first character.
    pub start: usize,
    /// Byte offset just past the finding's last character.
    pub end: usize,
    /// Position of the finding's first character.
    pub first: Position,
    /// Position of the finding's last character.
    pub last: Position,
}

/// One line of a text, without its line break.
pub(crate) struct Line<'a> {
    /// Line number, from 1.
    pub(crate) number: usize,
    /// Byte offset of the line's first byte in the text.
    pub(crate) start: usize,
    /// The line's characters.
    pub(crate) text: &'a str,
}

/// The lines of `text`, split as [`Position`] describes. A text that ends with a line break has no
/// empty line after it, as with [`str::lines`].
pub(crate) const fn lines(text: &str) -> Lines<'_> {
    Lines {
        rest: text,
        start: 0,
        number: 0,
    }
}

/// Iterator returned by [`lines`].
pub(crate) struct Lines<'a> {
    /// The text after the lines already returned.
    rest: &'a str,
    /// Byte offset of `rest` in the text.
    start: usize,
    /// Number of lines already returned.
    number: usize,
}

impl<'a> Iterator for Lines<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Line<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        let end = self.rest.find(['\n', '\r']).unwrap_or(self.rest.len());
        // `find` returns the offset of a character, so the split is on a character boundary.
        let (text, after) = self.rest.split_at_checked(end)?;
        let after = after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix(['\n', '\r']))
            .unwrap_or(after);
        self.number += 1;
        let line = Line {
            number: self.number,
            start: self.start,
            text,
        };
        self.start += self.rest.len() - after.len();
        self.rest = after;
        Some(line)
    }
}
