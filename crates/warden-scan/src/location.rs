//! Where a finding is in the text it was found in, the lines of a text, and the positions of byte
//! offsets in it.

#[cfg(test)]
mod tests;

use core::iter::Peekable;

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

/// The positions of byte offsets in a text, for a detector that finds secrets across lines. Each
/// offset is counted from the one asked before it, so the offsets of a whole text, asked in
/// increasing order, cost one reading of the text.
pub(crate) struct Positions<'t> {
    /// The lines after [`Self::line`].
    lines: Peekable<Lines<'t>>,
    /// The line of the last offset asked.
    line: Line<'t>,
    /// Bytes of that line counted so far.
    counted: usize,
    /// Columns those bytes take.
    columns: usize,
}

impl<'t> Positions<'t> {
    /// The positions of offsets in `text`.
    pub(crate) fn new(text: &'t str) -> Self {
        Self {
            lines: lines(text).peekable(),
            line: Line {
                number: 1,
                start: 0,
                text: "",
            },
            counted: 0,
            columns: 0,
        }
    }

    /// The position of the character at byte `offset`: an offset on a character boundary, no
    /// smaller than the one asked before. The line break of a line counts a column per byte.
    pub(crate) fn of(&mut self, offset: usize) -> Position {
        while let Some(line) = self.lines.next_if(|line| line.start <= offset) {
            self.line = line;
            self.counted = 0;
            self.columns = 0;
        }
        let within = offset.saturating_sub(self.line.start);
        let in_text = within.min(self.line.text.len());
        if let Some(part) = self.line.text.get(self.counted..in_text) {
            self.columns += part.chars().count();
            self.counted = in_text;
        }
        Position {
            line: self.line.number,
            column: self.columns + 1 + (within - in_text),
        }
    }
}
