//! The pass over a text that finds the candidate phrases of each layout and checks them (see the
//! parent module for the layouts).

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use zeroize::{Zeroize, Zeroizing};

use super::Phrase;
use super::checksum::validate;
use super::wordlist::{ABSENT, Ids, LANGUAGES, Languages, Normalizer};
use crate::location::{Line, Location, Position};

/// Fewest words in a phrase.
const MIN_WORDS: usize = 12;

/// Most words a candidate may have and still be checked: the longest phrase, 24 words, and two
/// list words next to it. A longer sequence of list words is a word list or prose, not a phrase.
const MAX_CANDIDATE: usize = 26;

/// Highest number that marks a word of a numbered layout.
const MAX_NUMBER: usize = 24;

/// Whether `c` belongs to a word: a letter of any script, or one of the combining marks that the
/// NFKD forms of list words hold (the Latin accents and the kana sound marks).
pub(super) fn is_word_char(c: char) -> bool {
    c.is_alphabetic() || matches!(c, '\u{300}'..='\u{36F}' | '\u{3099}' | '\u{309A}')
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

/// A candidate found valid, before overlaps are resolved.
struct Found {
    /// The layout it was read in.
    layout: Layout,
    /// Lists in which it is valid.
    languages: Languages,
    /// Number of words.
    words: usize,
    /// From the earliest word to the latest.
    location: Location,
}

/// Checks the candidate whose words have these indices and spans, in this order, and records it
/// if it is valid.
fn check(ids: &[Ids], spans: &[Span], layout: Layout, found: &mut Vec<Found>) -> bool {
    let languages = validate(ids);
    match spans.iter().copied().reduce(Span::cover) {
        Some(span) if !languages.is_empty() => {
            found.push(Found {
                layout,
                languages,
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
        _ => false,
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
    /// A sequence of 12 to 26 words is checked in windows of the longest phrase length that fits,
    /// so up to two list words before or after the phrase do not hide it: first the window that
    /// ends with the sequence, since labels usually come first, then one word earlier, and so on.
    /// The first valid window is recorded.
    fn finish(&mut self, layout: Layout, found: &mut Vec<Found>) {
        let len = self.len;
        // `get` fails when more words were pushed than kept: such a sequence is not checked.
        if len >= MIN_WORDS
            && let (Some(ids), Some(spans)) = (self.ids.get(..len), self.spans.get(..len))
        {
            // `len` is at least 12, so the window is at least 12 words long, and `windows`, which
            // panics on a length of 0, cannot panic.
            let window = len - len % 3;
            for (ids, spans) in ids.windows(window).zip(spans.windows(window)).rev() {
                if check(ids, spans, layout, found) {
                    break;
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
    /// text lists another phrase.
    fn add(&mut self, slot: usize, word: &Word, found: &mut Vec<Found>) {
        let bit = 1_u32 << slot;
        if self.held & bit != 0 {
            self.finish(found);
        }
        if let (Some(ids), Some(span)) = (self.ids.get_mut(slot), self.spans.get_mut(slot)) {
            *ids = word.ids;
            *span = word.span;
            self.held |= bit;
        }
    }

    /// Ends the layout: checks it, then wipes it.
    ///
    /// The words numbered 1 to `m` without a gap are a candidate when `m` is 12 or more; the
    /// first `m` rounded down to a phrase length are checked in the order of their numbers.
    fn finish(&mut self, found: &mut Vec<Found>) {
        let count = (0..MAX_NUMBER)
            .take_while(|&slot| self.held & 1 << slot != 0)
            .count();
        let words = count - count % 3;
        if count >= MIN_WORDS
            && let (Some(ids), Some(spans)) = (self.ids.get(..words), self.spans.get(..words))
        {
            check(ids, spans, Layout::Numbered, found);
        }
        self.ids.zeroize();
        self.held = 0;
    }
}

/// The characters between two words, or before the first word or after the last word of a line.
///
/// The characters that may stand between the words of a written-down phrase are "soft":
/// whitespace, digits, the separators `, ; |` and their CJK forms, the label marks `. : =`,
/// brackets, quotes, dashes, `# * + >`, bullets and the byte order mark. Any other character is
/// "hard" and ends a phrase.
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

    /// Whether two words with this gap between them can be words of one phrase: the gap is soft,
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
pub(super) struct Scanner {
    /// The word being read, in list form.
    normalizer: Normalizer,
    /// Valid candidates.
    found: Vec<Found>,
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

impl Scanner {
    /// A scanner at the start of a text.
    pub(super) fn new() -> Self {
        Self {
            normalizer: Normalizer::new(),
            found: Vec::new(),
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
    pub(super) fn line(&mut self, line: &Line<'_>) {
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

    /// Ends the text and returns the phrases found.
    pub(super) fn finish(mut self) -> Vec<Phrase> {
        self.run.finish(Layout::Line, &mut self.found);
        self.block.finish(Layout::Block, &mut self.found);
        self.column.finish(Layout::Column, &mut self.found);
        self.numbered.finish(&mut self.found);
        resolve(core::mem::take(&mut self.found))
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
                .add(self.pending_slot, &pending, &mut self.found);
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
                self.run.finish(Layout::Line, &mut self.found);
            }
            self.run.push(&word);
            let wrapped = tail.is_some_and(|suffix| Gap::across(&suffix, before).joins());
            if !inline && !wrapped {
                self.block.finish(Layout::Block, &mut self.found);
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
            self.run.finish(Layout::Line, &mut self.found);
            self.block.finish(Layout::Block, &mut self.found);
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
                .add(self.pending_slot, &pending, &mut self.found);
            facts.numbered = true;
        }
        self.run.finish(Layout::Line, &mut self.found);

        if facts.words == 0 {
            // A blank line ends the block and the column. A line with other characters but no
            // word, such as a rule or a table border, is passed over.
            if !suffix.visible {
                self.block.finish(Layout::Block, &mut self.found);
                self.block_tail = None;
                self.column.finish(Layout::Column, &mut self.found);
                self.column_tail = None;
            }
            return;
        }

        if facts.last_listed && !suffix.hard {
            self.block_tail = Some(*suffix);
        } else {
            self.block.finish(Layout::Block, &mut self.found);
            self.block_tail = None;
        }

        let alone = facts.words == 1 && !facts.prefix.hard && !suffix.hard;
        match self.first.take() {
            Some(word) if alone => {
                let joined = self
                    .column_tail
                    .is_some_and(|tail| Gap::across(&tail, &facts.prefix).joins());
                if !joined {
                    self.column.finish(Layout::Column, &mut self.found);
                }
                self.column.push(&word);
                self.column_tail = Some(*suffix);
            }
            _ => {
                self.column.finish(Layout::Column, &mut self.found);
                self.column_tail = None;
            }
        }

        // A line with words but no numbered word ends the numbered layout.
        if !facts.numbered {
            self.numbered.finish(&mut self.found);
        }
    }
}

/// Keeps the valid candidates that do not overlap, in text order.
///
/// Candidates with more words go first: a longer phrase passes its checksum by chance far more
/// rarely (1 in 256 for 24 words against 1 in 16 for 12), so of two overlapping candidates the
/// longer one is the likelier phrase. Among equals the layout decides, then the position.
fn resolve(mut found: Vec<Found>) -> Vec<Phrase> {
    found.sort_by(|a, b| {
        b.words
            .cmp(&a.words)
            .then(a.layout.cmp(&b.layout))
            .then(a.location.start.cmp(&b.location.start))
    });
    let mut kept = BTreeMap::<usize, Phrase>::new();
    for candidate in found {
        let Location { start, end, .. } = candidate.location;
        // Kept candidates do not overlap, so only the last one starting before `end` can reach
        // past `start`.
        let overlaps = kept
            .range(..end)
            .next_back()
            .is_some_and(|(_, phrase)| phrase.location.end > start);
        if !overlaps {
            kept.insert(
                start,
                Phrase {
                    languages: candidate.languages,
                    words: candidate.words,
                    location: candidate.location,
                },
            );
        }
    }
    kept.into_values().collect()
}
