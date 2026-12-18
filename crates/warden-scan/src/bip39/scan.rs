//! The pass over a text that finds the candidates of each layout and checks them (see the parent
//! module for the layouts).
//!
//! The pass reads words of the BIP-39 lists and is shared by the detectors of seeds written with
//! them: the BIP-39 detector and the Electrum detector. Each detector says, through [`Check`],
//! which numbers of words a candidate may have and what makes its words a seed.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use zeroize::{Zeroize, Zeroizing};

use super::wordlist::{ABSENT, Ids, LANGUAGES, Normalizer};
use crate::location::{Line, Location, Position, lines};

/// Most list words in a row that are kept for a check: the longest BIP-39 phrase, 24 words, and
/// two list words next to it. A longer sequence of list words is a word list or prose, not a seed,
/// and is not checked.
const MAX_CANDIDATE: usize = 26;

/// Highest number that marks a word of a numbered layout.
const MAX_NUMBER: usize = 24;

/// Whether `c` belongs to a word: a letter of any script, or one of the combining marks that the
/// NFKD forms of list words hold.
pub(crate) fn is_word_char(c: char) -> bool {
    c.is_alphabetic() || is_mark(c)
}

/// Whether `c` is one of the combining marks that the NFKD forms of list words hold: the Latin
/// accents and the kana sound marks.
pub(crate) const fn is_mark(c: char) -> bool {
    matches!(c, '\u{300}'..='\u{36F}' | '\u{3099}' | '\u{309A}')
}

/// The layout a candidate was read in. When two valid candidates overlap and have as many words,
/// the one whose layout comes first is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Layout {
    /// Words marked 1, 2, 3 and so on, read in the order of their numbers.
    Numbered,
    /// Words on one line.
    Line,
    /// One word per line.
    Column,
    /// Words over several lines, read line by line.
    Block,
}

/// Where a word is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    /// Byte offset of the first character.
    start: usize,
    /// Byte offset just past the last character.
    end: usize,
    /// Position of the first character.
    first: Position,
    /// Position of the last character.
    last: Position,
}

impl Span {
    /// The span of no word, to fill unused slots.
    const NONE: Self = Self {
        start: 0,
        end: 0,
        first: Position { line: 0, column: 0 },
        last: Position { line: 0, column: 0 },
    };

    /// The smallest span that holds both spans.
    fn cover(self, other: Self) -> Self {
        let (start, first) = if other.start < self.start {
            (other.start, other.first)
        } else {
            (self.start, self.first)
        };
        let (end, last) = if other.end > self.end {
            (other.end, other.last)
        } else {
            (self.end, self.last)
        };
        Self {
            start,
            end,
            first,
            last,
        }
    }
}

/// A list word of the text: its indices, which are as secret as the word, and where it is.
#[derive(Clone, Copy)]
struct Word {
    /// Index in each list.
    ids: Ids,
    /// Where the word is.
    span: Span,
}

impl Zeroize for Word {
    fn zeroize(&mut self) {
        self.ids.zeroize();
    }
}

/// What a detector checks in the candidates the pass finds.
pub(crate) trait Check {
    /// What a valid candidate yields, such as the lists in which it is valid.
    type Valid: Copy;

    /// The numbers of words a seed may have, longest first, when `words` list words are read in a
    /// row or numbered from 1 without a gap. Empty when no seed is read from that many.
    ///
    /// A line, block or column of `words` list words is checked in windows of each length in turn,
    /// from the window that ends with the sequence back to the one that starts it; a numbered
    /// layout is checked from word 1 for each length in turn. The first valid window is recorded.
    /// A length of 0 or above `words` gives no window.
    fn lengths(&self, words: usize) -> &'static [usize];

    /// What the candidate whose words have these indices, in this order, yields when it is valid.
    fn check(&self, ids: &[Ids]) -> Option<Self::Valid>;
}

/// A valid candidate: what its check yields, how many words it has and where it is.
pub(crate) struct Finding<V> {
    /// What the check yields.
    pub(crate) valid: V,
    /// Number of words.
    pub(crate) words: usize,
    /// From the first character of the earliest word to the last character of the latest.
    pub(crate) location: Location,
}

/// Every valid candidate in `text`, in text order. The candidates do not overlap.
pub(crate) fn find<C: Check>(text: &str, check: C) -> Vec<Finding<C::Valid>> {
    let mut scanner = Scanner::new(check);
    for line in lines(text) {
        scanner.line(&line);
    }
    scanner.finish()
}

/// A candidate found valid, before overlaps are resolved.
struct Found<V> {
    /// The layout it was read in.
    layout: Layout,
    /// What its check yields.
    valid: V,
    /// Number of words.
    words: usize,
    /// From the earliest word to the latest.
    location: Location,
}

/// A detector's check and the valid candidates found so far.
struct Checked<C: Check> {
    /// The check.
    check: C,
    /// Valid candidates.
    found: Vec<Found<C::Valid>>,
}

impl<C: Check> Checked<C> {
    /// Checks the candidate whose words have these indices and spans, in this order, and records it
    /// if it is valid.
    fn candidate(&mut self, ids: &[Ids], spans: &[Span], layout: Layout) -> bool {
        let Some(span) = spans.iter().copied().reduce(Span::cover) else {
            return false;
        };
        let Some(valid) = self.check.check(ids) else {
            return false;
        };
        self.found.push(Found {
            layout,
            valid,
            words: ids.len(),
            location: Location {
                start: span.start,
                end: span.end,
                first: span.first,
                last: span.last,
            },
        });
        true
    }
}

/// The words of a candidate of the line, column and block layouts, in text order. Up to
/// [`MAX_CANDIDATE`] words are kept; `len` counts every word pushed, so a longer sequence is
/// known to be too long and is not checked.
struct Sequence {
    /// Indices of the words, wiped when the sequence is checked or dropped.
    ids: Zeroizing<[Ids; MAX_CANDIDATE]>,
    /// Where the words are.
    spans: [Span; MAX_CANDIDATE],
    /// Number of words pushed since the sequence started.
    len: usize,
}

impl Sequence {
    /// An empty sequence.
    fn new() -> Self {
        Self {
            ids: Zeroizing::new([[ABSENT; LANGUAGES]; MAX_CANDIDATE]),
            spans: [Span::NONE; MAX_CANDIDATE],
            len: 0,
        }
    }

    /// Adds the next word.
    fn push(&mut self, word: &Word) {
        if let (Some(ids), Some(span)) = (self.ids.get_mut(self.len), self.spans.get_mut(self.len))
        {
            *ids = word.ids;
            *span = word.span;
        }
        self.len = self.len.saturating_add(1);
    }

    /// Ends the sequence: checks it, then wipes it.
    ///
    /// The sequence is checked in windows of each length the check gives for its number of
    /// words, so list words before or after a seed do not hide it: first the window that ends
    /// with the sequence, since labels usually come first, then one word earlier, and so on. The
    /// first valid window is recorded.
    fn finish<C: Check>(&mut self, layout: Layout, checked: &mut Checked<C>) {
        let len = self.len;
        // `get` fails when more words were pushed than kept: such a sequence is not checked.
        if let (Some(ids), Some(spans)) = (self.ids.get(..len), self.spans.get(..len)) {
            'lengths: for &length in checked.check.lengths(len) {
                // The window that ends at `end` starts at `end - length`. A length above `len`
                // gives no end, and one of 0 gives empty windows, which are never valid.
                for end in (length..=len).rev() {
                    let window = end - length..end;
                    if let (Some(ids), Some(spans)) = (ids.get(window.clone()), spans.get(window))
                        && checked.candidate(ids, spans, layout)
                    {
                        break 'lengths;
                    }
                }
            }
        }
        self.ids.zeroize();
        self.len = 0;
    }
}

/// The words of a numbered layout, each in the slot of its number: slot `n - 1` holds the word
/// numbered `n`.
struct Numbered {
    /// Indices of the words, wiped when the layout is checked or dropped.
    ids: Zeroizing<[Ids; MAX_NUMBER]>,
    /// Where the words are.
    spans: [Span; MAX_NUMBER],
    /// Bit `s` is set when slot `s` holds a word.
    held: u32,
}

impl Numbered {
    /// An empty layout.
    fn new() -> Self {
        Self {
            ids: Zeroizing::new([[ABSENT; LANGUAGES]; MAX_NUMBER]),
            spans: [Span::NONE; MAX_NUMBER],
            held: 0,
        }
    }

    /// Puts `word` in `slot`, below [`MAX_NUMBER`]. A slot already held starts a new layout: the
    /// text lists another seed.
    fn add<C: Check>(&mut self, slot: usize, word: &Word, checked: &mut Checked<C>) {
        let bit = 1_u32 << slot;
        if self.held & bit != 0 {
            self.finish(checked);
        }
        if let (Some(ids), Some(span)) = (self.ids.get_mut(slot), self.spans.get_mut(slot)) {
            *ids = word.ids;
            *span = word.span;
            self.held |= bit;
        }
    }

    /// Ends the layout: checks it, then wipes it.
    ///
    /// The words numbered 1 to `m` without a gap are checked in the order of their numbers: the
    /// first words, as many as each length the check gives for `m` in turn, until one is valid.
    fn finish<C: Check>(&mut self, checked: &mut Checked<C>) {
        let count = (0..MAX_NUMBER)
            .take_while(|&slot| self.held & 1 << slot != 0)
            .count();
        // `count` is at most [`MAX_NUMBER`], the number of slots, so the first `get` holds, and
        // the second fails for a length above `count`.
        if let (Some(ids), Some(spans)) = (self.ids.get(..count), self.spans.get(..count)) {
            for &length in checked.check.lengths(count) {
                if let (Some(ids), Some(spans)) = (ids.get(..length), spans.get(..length))
                    && checked.candidate(ids, spans, Layout::Numbered)
                {
                    break;
                }
            }
        }
        self.ids.zeroize();
        self.held = 0;
    }
}

/// The characters between two words, or before the first word or after the last word of a line.
///
/// The characters that may stand between the words of a written-down seed are "soft":
/// whitespace, digits, the separators `, ; |` and their CJK forms, the label marks `. : =`,
/// brackets, quotes, dashes, `# * + >`, bullets and the byte order mark. Any other character is
/// "hard" and ends a seed.
#[derive(Clone, Copy, Default)]
struct Gap {
    /// Holds a hard character.
    hard: bool,
    /// Holds whitespace, a digit or a separator.
    separator: bool,
    /// Holds a label mark: `.`, `:` or `=`.
    label: bool,
    /// Holds a digit.
    digit: bool,
    /// Holds a character other than whitespace.
    visible: bool,
    /// A hard character follows the last number.
    hard_after_number: bool,
    /// The digits of the last number are still being read.
    in_number: bool,
    /// Value of the last number, saturating.
    number: u32,
    /// Digits in the last number, saturating.
    digits: u32,
}

impl Gap {
    /// Adds the next character.
    fn push(&mut self, c: char) {
        if !c.is_whitespace() {
            self.visible = true;
        }
        if let Some(value) = c.to_digit(10) {
            if !self.in_number {
                self.in_number = true;
                self.number = 0;
                self.digits = 0;
                self.hard_after_number = false;
            }
            self.number = self.number.saturating_mul(10).saturating_add(value);
            self.digits = self.digits.saturating_add(1);
            self.separator = true;
            self.digit = true;
            return;
        }
        self.in_number = false;
        match c {
            ',' | ';' | '|' | '\u{3001}' | '\u{FF0C}' => self.separator = true,
            '.' | ':' | '=' => self.label = true,
            '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`' | '\u{2018}' | '\u{2019}'
            | '\u{201C}' | '\u{201D}' | '-' | '\u{2013}' | '\u{2014}' | '#' | '*' | '+' | '>'
            | '\u{2022}' | '\u{B7}' | '\u{FEFF}' => {}
            _ if c.is_whitespace() => self.separator = true,
            _ => {
                self.hard = true;
                self.hard_after_number = true;
            }
        }
    }

    /// Whether two words with this gap between them can be words of one seed: the gap is soft,
    /// it separates, and a label mark in it comes with a digit. So `1. word 2. word` and
    /// `word, word` join, while `seed: word` and `word.word` do not.
    const fn joins(&self) -> bool {
        !self.hard && self.separator && (!self.label || self.digit)
    }

    /// The gap from the end of one line, over the line break, to the first word of a later line.
    const fn across(suffix: &Self, prefix: &Self) -> Self {
        Self {
            hard: suffix.hard || prefix.hard,
            separator: true,
            label: suffix.label || prefix.label,
            digit: suffix.digit || prefix.digit,
            visible: true,
            hard_after_number: false,
            in_number: false,
            number: 0,
            digits: 0,
        }
    }

    /// The slot of the word after this gap in a numbered layout, its number minus one: the gap's
    /// last number has one or two digits, is 1 to [`MAX_NUMBER`], and only soft characters follow
    /// it. What comes before the number does not matter.
    fn slot(&self) -> Option<usize> {
        if self.hard_after_number || !(1..=2).contains(&self.digits) {
            return None;
        }
        usize::try_from(self.number)
            .ok()?
            .checked_sub(1)
            .filter(|&slot| slot < MAX_NUMBER)
    }
}

/// What is known about the line being read.
#[derive(Default)]
struct LineFacts {
    /// Words read so far, list words or not.
    words: usize,
    /// The last word read is a list word.
    last_listed: bool,
    /// The gap before the first word.
    prefix: Gap,
    /// A numbered word of the line was added to the numbered layout.
    numbered: bool,
}

/// A word being read: where it starts and how far it has got.
struct Token {
    /// Byte offset of the first character.
    start: usize,
    /// Byte offset just past the last character read.
    end: usize,
    /// Column of the first character.
    first: usize,
    /// Column of the last character read.
    last: usize,
}

/// The state of the pass over a text.
struct Scanner<C: Check> {
    /// The word being read, in list form.
    normalizer: Normalizer,
    /// The check, and the valid candidates.
    checked: Checked<C>,
    /// The current line candidate.
    run: Sequence,
    /// The current block candidate.
    block: Sequence,
    /// The current column candidate.
    column: Sequence,
    /// The current numbered candidate.
    numbered: Numbered,
    /// The suffix of the last line with words, when that line ended in a list word with no hard
    /// character after it, and no blank line came since: the block may go on.
    block_tail: Option<Gap>,
    /// The suffix of the last line of the column, while it may go on.
    column_tail: Option<Gap>,
    /// The first word of the line being read, when it is a list word.
    first: Zeroizing<Option<Word>>,
    /// A list word with a number before it, waiting for what follows it on its line.
    pending: Zeroizing<Option<Word>>,
    /// The slot of the pending word in the numbered layout.
    pending_slot: usize,
}

impl<C: Check> Scanner<C> {
    /// A scanner at the start of a text.
    fn new(check: C) -> Self {
        Self {
            normalizer: Normalizer::new(),
            checked: Checked {
                check,
                found: Vec::new(),
            },
            run: Sequence::new(),
            block: Sequence::new(),
            column: Sequence::new(),
            numbered: Numbered::new(),
            block_tail: None,
            column_tail: None,
            first: Zeroizing::new(None),
            pending: Zeroizing::new(None),
            pending_slot: 0,
        }
    }

    /// Reads the next line.
    fn line(&mut self, line: &Line<'_>) {
        let mut facts = LineFacts::default();
        let mut gap = Gap::default();
        let mut token: Option<Token> = None;
        for (column, (offset, c)) in (1..).zip(line.text.char_indices()) {
            let at = line.start + offset;
            if is_word_char(c) {
                let end = at + c.len_utf8();
                if let Some(token) = &mut token {
                    token.end = end;
                    token.last = column;
                } else {
                    self.normalizer.clear();
                    token = Some(Token {
                        start: at,
                        end,
                        first: column,
                        last: column,
                    });
                }
                self.normalizer.push(c);
            } else {
                if let Some(word) = token.take() {
                    self.word(&mut facts, &gap, &word, line.number);
                    gap = Gap::default();
                }
                gap.push(c);
            }
        }
        if let Some(word) = token.take() {
            self.word(&mut facts, &gap, &word, line.number);
            gap = Gap::default();
        }
        self.line_end(&mut facts, &gap);
    }

    /// Ends the text and returns the valid candidates that do not overlap.
    fn finish(mut self) -> Vec<Finding<C::Valid>> {
        self.run.finish(Layout::Line, &mut self.checked);
        self.block.finish(Layout::Block, &mut self.checked);
        self.column.finish(Layout::Column, &mut self.checked);
        self.numbered.finish(&mut self.checked);
        resolve(core::mem::take(&mut self.checked.found))
    }

    /// Reads a word that `before` precedes on its line.
    fn word(&mut self, facts: &mut LineFacts, before: &Gap, token: &Token, line: usize) {
        let first = facts.words == 0;
        if first {
            facts.prefix = *before;
        }
        let tail = if first { self.block_tail.take() } else { None };

        // A pending numbered word is complete when the next item of the list starts here.
        if let Some(pending) = self.pending.take()
            && before.slot().is_some()
        {
            self.numbered
                .add(self.pending_slot, &pending, &mut self.checked);
            facts.numbered = true;
        }

        let ids = self.normalizer.lookup();
        if let Some(ids) = ids {
            let word = Word {
                ids,
                span: Span {
                    start: token.start,
                    end: token.end,
                    first: Position {
                        line,
                        column: token.first,
                    },
                    last: Position {
                        line,
                        column: token.last,
                    },
                },
            };
            let inline = !first && facts.last_listed && before.joins();
            if !inline {
                self.run.finish(Layout::Line, &mut self.checked);
            }
            self.run.push(&word);
            let wrapped = tail.is_some_and(|suffix| Gap::across(&suffix, before).joins());
            if !inline && !wrapped {
                self.block.finish(Layout::Block, &mut self.checked);
            }
            self.block.push(&word);
            if first {
                *self.first = Some(word);
            }
            if let Some(slot) = before.slot() {
                *self.pending = Some(word);
                self.pending_slot = slot;
            }
        } else {
            self.run.finish(Layout::Line, &mut self.checked);
            self.block.finish(Layout::Block, &mut self.checked);
        }
        facts.words += 1;
        facts.last_listed = ids.is_some();
    }

    /// Ends the line; `suffix` is the gap after its last word, or the whole line when it has no
    /// word.
    fn line_end(&mut self, facts: &mut LineFacts, suffix: &Gap) {
        // A pending numbered word that ends its line is complete unless a hard character follows.
        if let Some(pending) = self.pending.take()
            && !suffix.hard
        {
            self.numbered
                .add(self.pending_slot, &pending, &mut self.checked);
            facts.numbered = true;
        }
        self.run.finish(Layout::Line, &mut self.checked);

        if facts.words == 0 {
            // A blank line ends the block and the column. A line with other characters but no
            // word, such as a rule or a table border, is passed over.
            if !suffix.visible {
                self.block.finish(Layout::Block, &mut self.checked);
                self.block_tail = None;
                self.column.finish(Layout::Column, &mut self.checked);
                self.column_tail = None;
            }
            return;
        }

        if facts.last_listed && !suffix.hard {
            self.block_tail = Some(*suffix);
        } else {
            self.block.finish(Layout::Block, &mut self.checked);
            self.block_tail = None;
        }

        let alone = facts.words == 1 && !facts.prefix.hard && !suffix.hard;
        match self.first.take() {
            Some(word) if alone => {
                let joined = self
                    .column_tail
                    .is_some_and(|tail| Gap::across(&tail, &facts.prefix).joins());
                if !joined {
                    self.column.finish(Layout::Column, &mut self.checked);
                }
                self.column.push(&word);
                self.column_tail = Some(*suffix);
            }
            _ => {
                self.column.finish(Layout::Column, &mut self.checked);
                self.column_tail = None;
            }
        }

        // A line with words but no numbered word ends the numbered layout.
        if !facts.numbered {
            self.numbered.finish(&mut self.checked);
        }
    }
}

/// Keeps the valid candidates that do not overlap, in text order.
///
/// Candidates with more words go first: a longer BIP-39 phrase passes its checksum by chance far
/// more rarely (1 in 256 for 24 words against 1 in 16 for 12), so of two overlapping candidates
/// the longer one is the likelier phrase. An Electrum version passes by chance about as rarely for
/// 12 words as for 13, and the same order serves. Among equals the layout decides, then the
/// position.
fn resolve<V>(mut found: Vec<Found<V>>) -> Vec<Finding<V>> {
    found.sort_by(|a, b| {
        b.words
            .cmp(&a.words)
            .then(a.layout.cmp(&b.layout))
            .then(a.location.start.cmp(&b.location.start))
    });
    let mut kept = BTreeMap::<usize, Finding<V>>::new();
    for candidate in found {
        let Location { start, end, .. } = candidate.location;
        // Kept candidates do not overlap, so only the last one starting before `end` can reach
        // past `start`.
        let overlaps = kept
            .range(..end)
            .next_back()
            .is_some_and(|(_, finding)| finding.location.end > start);
        if !overlaps {
            kept.insert(
                start,
                Finding {
                    valid: candidate.valid,
                    words: candidate.words,
                    location: candidate.location,
                },
            );
        }
    }
    kept.into_values().collect()
}
