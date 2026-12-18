//! BIP-39 recovery phrases written down in text (UT-DET-bip39, `THREAT_MODEL.md` T14).
//!
//! [`find`] reports every phrase of 12, 15, 18, 21 or 24 words from one of the ten official
//! wordlists whose checksum holds. A finding says where the phrase is, how many words it has and
//! which lists it is valid in; it never holds a word of it.
//!
//! # Words
//!
//! A word is a run of letters of any script, with the combining marks the lists use. It is
//! lower-cased and decomposed to the NFKD form of the lists before it is looked up, so a phrase
//! typed in upper case or in NFC is found. Every other character is a gap.
//!
//! The characters a written-down phrase puts between its words are soft: whitespace, digits,
//! `, ; |` and their CJK forms, the label marks `. : =`, brackets, quotes, dashes, `# * + >`,
//! bullets and the byte order mark. Two list words on one line join when the gap between them is
//! soft, holds whitespace, a digit or a separator, and has a digit wherever it has a label mark.
//! So `1. word 2. word`, `word, word` and `["word", "word"]` join, while `seed: word`, `word.word`,
//! `word/word` and `don't` do not. That keeps a label such as `Seed phrase:` (both words are in
//! the English list) out of the phrase that follows it, and stops a phrase at the end of a
//! sentence.
//!
//! # Layouts
//!
//! A phrase is read in four layouts at once:
//!
//! - **Line**: list words joined on one line.
//! - **Block**: list words joined over several lines, read line by line. A line break joins the
//!   last word of a line to the first word of a later one when only soft characters stand around
//!   it, by the same rule as a gap on one line. Lines that hold characters but no word, such as a
//!   rule or a table border, are passed over; a blank line ends the block. So a phrase on three
//!   lines of four words, or one that begins after `Recovery phrase:` and runs onto the next line,
//!   is found.
//! - **Column**: one list word per line, with only soft characters around it, on lines that follow
//!   each other as for a block. The column ignores lines with more than one word next to it, which
//!   the block would take in.
//! - **Numbered**: list words that a number from 1 to 24 precedes on their line, with only soft
//!   characters between the number and the word, and that end their line or the next number
//!   follows, read in the order of their numbers wherever they stand. So `Word 1: abandon` and a
//!   grid of two columns, numbered 1 to 6 on the left and 7 to 12 on the right, are found. The
//!   layout runs over lines that hold such words, blank lines included, and a number met twice
//!   starts a new one.
//!
//! A line, block or column of 12 to 26 words is checked in windows of the longest phrase length
//! that fits, so up to two list words before or after a phrase, such as a table header or a note,
//! do not hide it; a longer one is not checked, since 27 list words in a row are a word list or
//! prose, not a phrase. A numbered layout is checked from word 1 to the longest phrase length its
//! words numbered without a gap reach.
//!
//! # Checks
//!
//! A candidate is valid in a list when every word is in it and the BIP-39 checksum holds. Two
//! kinds of window are not reported even then. One whose word numbers rise or fall strictly is the
//! list itself, or a list of words sorted the same way. One in which at most half of the words are
//! distinct, or one word fills half of them, is structured text, such as a column of booleans or a
//! label before every word, or a public test phrase made from patterned entropy, such as `abandon`
//! eleven times and `about`. A phrase made from random entropy takes either form with a
//! probability below 1 in 200 million. Of two valid candidates that overlap, the one with more
//! words is kept, since a longer phrase passes its checksum by chance more rarely, then the one
//! whose layout comes first in the list above.
//!
//! # Limits
//!
//! Not found (`THREAT_MODEL.md` §15.1): phrases cut to the first four letters of each word,
//! Chinese phrases written without separators, words in compatibility forms (full-width letters)
//! or French and Spanish words without their accents, more than two list words directly next to a
//! phrase, unnumbered phrases laid out column by column, phrases split by a blank line unless
//! numbered, and other seed formats: Monero seeds and SLIP-39 shares (Electrum seeds have their own
//! detector, [`crate::electrum`]). The checksum is four to eight bits, so words that are not a
//! phrase pass it by chance one time in 16 to 256: a numbered or one-per-line list of exactly 12
//! to 26 list words in random order is a false positive one time in 16 (`THREAT_MODEL.md` §15.2).
//!
//! # Memory
//!
//! The text belongs to the caller. The detector wipes what it derives from it: the word being
//! normalized, the word indices of every candidate, the bit buffer of the checksum, and the
//! SHA-256 state and digest.

pub(crate) mod checksum;
pub(crate) mod scan;
pub(crate) mod wordlist;

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

pub use wordlist::{Language, Languages};

use crate::location::Location;

/// A recovery phrase found in a text. It holds where the phrase is and which lists it is valid in,
/// never a word of it, so it can be logged and reported as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Phrase {
    /// The lists in which the phrase is valid; never empty. Most phrases are valid in one list;
    /// the Chinese lists share many characters, so a Chinese phrase is often valid in both.
    pub languages: Languages,
    /// Number of words: 12, 15, 18, 21 or 24.
    pub words: usize,
    /// From the first character of the phrase's earliest word to the last character of its latest.
    pub location: Location,
}

/// Every recovery phrase in `text`, in text order. The phrases do not overlap.
#[must_use]
pub fn find(text: &str) -> Vec<Phrase> {
    scan::find(text, checksum::Checksum)
        .into_iter()
        .map(|finding| Phrase {
            languages: finding.valid,
            words: finding.words,
            location: finding.location,
        })
        .collect()
}
