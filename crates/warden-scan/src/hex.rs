//! Private keys written as 64 hexadecimal digits under a label that names them (UT-DET-hex,
//! `THREAT_MODEL.md` T14).
//!
//! Ethereum and the coins that share its keys write a private key as its 32 bytes in hexadecimal,
//! with or without `0x`: wallets export a key that way, and developers keep one in `.env` files,
//! scripts and configuration. Sixty-four hexadecimal digits are as often a hash, a transaction ID
//! or a public key, so [`find`] reports them only where a label names them as a private key.
//!
//! A finding holds the place of the key, never a character of it.
//!
//! # Reading
//!
//! A candidate is a run of 64 hexadecimal digits, alone or after `0x` or `0X`, with no ASCII letter
//! or digit on either side. Its label is the text before it:
//!
//! - **Same line**: the start of its line, back to the candidate before it, as in `PRIVATE_KEY=0x…`
//!   or `"privateKey": "0x…"`.
//! - **Line above**: when that holds no letter, the last line above that holds one, back to the
//!   candidate before it, as in a `Private key:` line over the key.
//! - **List**: when no letter at all comes between it and the candidate before it, line breaks
//!   included, the label of that candidate, as in `PRIVATE_KEYS=0x…,0x…` or a list of keys under
//!   `Private keys:`.
//! - **Table**: in a row of a table, the header of its column and nothing else. A table starts at
//!   a line with no candidate whose fields, split by tabs, `|`, commas or semicolons, name a
//!   private key in one of them, as the header of a CSV export of wallets does; it goes on while
//!   lines hold as many fields as its header, as the rows of CSV files and Markdown tables do.
//!
//! A label names a private key when, of its letters lowercased, the last `key` or `seed` comes
//! right after `private`, `priv`, `secret` or `signing`, or after `private` or `secret` followed by
//! `spend` or `view` (Monero's keys), with at most 12 letters after it. That reads `PRIVATE_KEY=`,
//! `--private-key `, `Private key (hex): `, `privateKeyToAccount("` and `Secret seed: `, and not
//! `"publicKey": "`, `checksum = "` or a sentence about private keys followed later by a hash.
//! `secret key` is what Ed25519 libraries call a private key; the 64-digit `SECRET_KEY` of a web
//! application is reported too, and is a secret as well.
//!
//! A labeled candidate is a key when its digits are not a placeholder, and its value is one that
//! wallets accept:
//!
//! - The digits take at least 10 of the 16 values and do not repeat a pattern of 32 digits or
//!   fewer, which keeps out `1111…`, `deadbeef…` and `0123456789abcdef…`. A random key takes fewer
//!   than 10 values about once in 10^12, and repeats such a pattern about once in 10^38.
//! - The value is from 1 to n − 1, n being the order of the secp256k1 group, as Ethereum and
//!   Bitcoin keys are. An Ed25519 key may take any value but falls outside that range about once
//!   in 10^38.
//!
//! # Limits
//!
//! Not found (`THREAT_MODEL.md` §15.1, G24): keys under no label, or under a label in other words
//! or another language (`pk`, `sk`, `PKEY`, a bare `key`, `accounts`, `from_key`, `clave privada`);
//! labels with more than 12 letters after their noun, or two lines above the key with another line
//! of letters between; keys broken over lines or into groups of digits, or that touch another ASCII
//! letter or digit; table fields after a separator inside quotes; and keys of other lengths, such
//! as 64-byte Ed25519 secret keys. The development keys that Hardhat, Anvil and Ganache print are
//! reported like any key, since anyone can use them; so is a hash labeled as a private key's, as
//! in `privateKeyHash: 0x…` (`THREAT_MODEL.md` §15.2).
//!
//! # Memory
//!
//! The text belongs to the caller. The detector reads the digits in place, and decodes those of a
//! labeled candidate into 32 bytes for the range check, which it wipes.

#[cfg(test)]
mod tests;

use zeroize::Zeroizing;

use crate::location::{Line, Location, Position, lines};
use crate::secp256k1::in_range;

/// Hexadecimal digits a key has: two for each of its 32 bytes.
const DIGITS: usize = 64;

/// The words that end a label of a private key.
const NOUNS: [&str; 2] = ["key", "seed"];

/// The words that come right before the noun in a label of a private key.
const NAMES: [&str; 8] = [
    "private",
    "priv",
    "secret",
    "signing",
    "privatespend",
    "privateview",
    "secretspend",
    "secretview",
];

/// Most letters a label may hold after its noun: room for `hex`, `ToAccount`, `of account` or
/// `bytes.fromhex`, not for a sentence.
const AFTER_NOUN: usize = 12;

/// Fewest values the digits of a key take.
const VALUES: usize = 10;

/// Longest pattern whose repetition makes a placeholder.
const PERIOD: usize = 32;

/// The characters that may split the fields of a table, in the order a header is tried with them.
const SEPARATORS: [char; 4] = ['\t', '|', ',', ';'];

/// A private key found in a text. It holds the key's place, never a character of the key, so it can
/// be logged and reported as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    /// From the key's first character to its last, `0x` included.
    pub location: Location,
}

/// Every private key in `text`, in text order. The keys do not overlap.
#[must_use]
pub fn find(text: &str) -> Vec<Key> {
    let mut reader = Reader {
        keys: Vec::new(),
        shared: None,
        label: None,
        table: None,
    };
    for line in lines(text) {
        reader.line(&line);
    }
    reader.keys
}

/// A reading of a text, line by line.
struct Reader<'t> {
    /// The keys found so far.
    keys: Vec<Key>,
    /// Whether the last candidate was labeled as a private key, while no letter has followed it:
    /// the next candidate shares its label.
    shared: Option<bool>,
    /// The last line part, on a line read before, that holds a letter since the last candidate:
    /// the label of the next candidate when its own line holds no letter before it.
    label: Option<&'t str>,
    /// The table whose rows are being read.
    table: Option<Table>,
}

/// A table whose header names a private key in one of its columns.
struct Table {
    /// The character between fields.
    separator: char,
    /// Whether the header of each column names a private key.
    columns: Vec<bool>,
}

impl Table {
    /// Whether `line` is a row of the table: it holds as many fields as the header. A line of
    /// prose that happened to read as a header seldom has the same number of fields as the next.
    fn has_row(&self, line: &str) -> bool {
        line.matches(self.separator).count() + 1 == self.columns.len()
    }
}

impl<'t> Reader<'t> {
    /// Reads `line`.
    fn line(&mut self, line: &Line<'t>) {
        if self
            .table
            .as_ref()
            .is_some_and(|table| !table.has_row(line.text))
        {
            self.table = None;
        }
        let separator = self.table.as_ref().map(|table| table.separator);
        let mut place = Place {
            since: 0,
            field: 0,
            candidate: false,
        };
        // The byte offset and the column of the first character of the current run.
        let mut run: Option<(usize, usize)> = None;
        for (column, (offset, c)) in (1..).zip(line.text.char_indices()) {
            if c.is_ascii_alphanumeric() {
                run = run.or(Some((offset, column)));
                continue;
            }
            if let Some(start) = run.take() {
                self.run(line, start, offset, &mut place);
            }
            if Some(c) == separator {
                place.field += 1;
            }
        }
        if let Some(start) = run {
            self.run(line, start, line.text.len(), &mut place);
        }
        if let Some(rest) = line.text.get(place.since..).filter(|rest| has_letter(rest)) {
            self.shared = None;
            self.label = Some(rest);
        }
        if self.table.is_none() && !place.candidate {
            self.table = header(line.text);
        }
    }

    /// Reads the run of ASCII letters and digits of `line` that starts at byte `offset` and column
    /// `column` and ends before byte `end`, and records it if it is a key.
    fn run(
        &mut self,
        line: &Line<'t>,
        (offset, column): (usize, usize),
        end: usize,
        place: &mut Place,
    ) {
        let Some(digits) = line.text.as_bytes().get(offset..end).and_then(candidate) else {
            return;
        };
        let before = line.text.get(place.since..offset).unwrap_or_default();
        let labeled = if let Some(table) = &self.table {
            table.columns.get(place.field).copied().unwrap_or(false)
        } else if has_letter(before) {
            names_a_private_key(before)
        } else {
            self.shared
                .unwrap_or_else(|| self.label.is_some_and(names_a_private_key))
        };
        self.shared = Some(labeled);
        self.label = None;
        place.since = end;
        place.candidate = true;
        if labeled && is_key(digits) {
            self.keys.push(Key {
                location: Location {
                    start: line.start + offset,
                    end: line.start + end,
                    first: Position {
                        line: line.number,
                        column,
                    },
                    last: Position {
                        line: line.number,
                        // The run is ASCII, so it has a column per byte, and it holds at least
                        // 64 of them.
                        column: column + (end - offset - 1),
                    },
                },
            });
        }
    }
}

/// Where the reading of a line is.
struct Place {
    /// Byte offset, in the line, of the text since the last candidate on it.
    since: usize,
    /// Separators of the table read so far on the line: the index of the current field.
    field: usize,
    /// Whether the line holds a candidate so far.
    candidate: bool,
}

/// The 64 hexadecimal digits of `run`, a run of ASCII letters and digits, when it is a candidate:
/// those digits alone or after `0x` or `0X`.
fn candidate(run: &[u8]) -> Option<&[u8]> {
    let digits = match run {
        [b'0', b'x' | b'X', digits @ ..] => digits,
        digits => digits,
    };
    (digits.len() == DIGITS && digits.iter().all(u8::is_ascii_hexdigit)).then_some(digits)
}

/// Whether `text` holds a letter, of any script.
fn has_letter(text: &str) -> bool {
    text.chars().any(char::is_alphabetic)
}

/// Whether `label` names a private key: of its letters lowercased, the last noun comes right after
/// a name, with at most [`AFTER_NOUN`] letters after it.
fn names_a_private_key(label: &str) -> bool {
    // The label's letters from its end. Letters of other scripts count, and match no word.
    let letters = || {
        label
            .chars()
            .rev()
            .filter(|c| c.is_alphabetic())
            .map(|c| c.to_ascii_lowercase())
    };
    let ends_with =
        |skip: usize, word: &str| letters().skip(skip).take(word.len()).eq(word.chars().rev());
    // The fewest letters after a noun belong to the last noun.
    let Some((after, noun)) = (0..=AFTER_NOUN).find_map(|after| {
        NOUNS
            .into_iter()
            .find(|noun| ends_with(after, noun))
            .map(|noun| (after, noun))
    }) else {
        return false;
    };
    NAMES
        .into_iter()
        .any(|name| ends_with(after + noun.len(), name))
}

/// The table that `line`, a line with no candidate, starts when it is a header: its fields, split
/// by the first of [`SEPARATORS`] it holds that gives such a field, include one that names a
/// private key.
fn header(line: &str) -> Option<Table> {
    // A header must spell a noun out in one piece: most lines do not, and need no split.
    let nouns = NOUNS.into_iter().any(|noun| {
        line.as_bytes()
            .windows(noun.len())
            .any(|window| window.eq_ignore_ascii_case(noun.as_bytes()))
    });
    if !nouns {
        return None;
    }
    SEPARATORS.iter().find_map(|&separator| {
        if !line.contains(separator) {
            return None;
        }
        let columns: Vec<bool> = line.split(separator).map(names_a_private_key).collect();
        columns
            .contains(&true)
            .then_some(Table { separator, columns })
    })
}

/// Whether the 64 hexadecimal digits `digits` are a key: not a placeholder, and from 1 to n − 1.
fn is_key(digits: &[u8]) -> bool {
    if !varied(digits) {
        return false;
    }
    // Wiped when it goes out of scope: it holds the key.
    let mut bytes = Zeroizing::new([0_u8; DIGITS / 2]);
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
        *byte = (value(high) << 4) | value(low);
    }
    in_range(bytes.as_slice())
}

/// Whether `digits` take at least [`VALUES`] values and repeat no pattern of [`PERIOD`] digits or
/// fewer, letter case aside.
fn varied(digits: &[u8]) -> bool {
    let values = b"0123456789abcdef"
        .iter()
        .filter(|value| digits.iter().any(|digit| digit.eq_ignore_ascii_case(value)))
        .count();
    values >= VALUES && !(1..=PERIOD).any(|period| repeats(digits, period))
}

/// Whether every digit of `digits` is the one `period` places after it, letter case aside.
fn repeats(digits: &[u8], period: usize) -> bool {
    digits
        .iter()
        .zip(digits.iter().skip(period))
        .all(|(digit, later)| digit.eq_ignore_ascii_case(later))
}

/// The value of `digit`, one of `0` to `9`, `a` to `f` and `A` to `F`. The low four bits of `a` to
/// `f`, and of `A` to `F`, are 1 to 6.
const fn value(digit: u8) -> u8 {
    if digit.is_ascii_digit() {
        digit - b'0'
    } else {
        (digit & 0x0f) + 9
    }
}
