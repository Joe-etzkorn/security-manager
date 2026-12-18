//! The BIP-39 checksum, and the checks that tell a phrase from a sorted or repetitive list of
//! words.
//!
//! A phrase of `n` words is `11 n` bits: the indices of its words, eleven bits each, most
//! significant first. The first `32 n / 3` bits are the entropy, and the last `n / 3` bits must
//! equal the first bits of the SHA-256 of the entropy.

#[cfg(test)]
mod tests;

use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize as _, Zeroizing};

use super::scan::Check;
use super::wordlist::{Ids, Language, Languages, index};

/// The check of the BIP-39 detector: a candidate is a phrase of 12, 15, 18, 21 or 24 words that is
/// valid in at least one list (see [`validate`]).
pub(super) struct Checksum;

impl Check for Checksum {
    type Valid = Languages;

    /// The longest phrase length that fits in 12 to 26 words, so up to two list words next to a
    /// phrase do not hide it.
    fn lengths(&self, words: usize) -> &'static [usize] {
        match words {
            12..=14 => &[12],
            15..=17 => &[15],
            18..=20 => &[18],
            21..=23 => &[21],
            24..=26 => &[24],
            _ => &[],
        }
    }

    fn check(&self, ids: &[Ids]) -> Option<Languages> {
        let languages = validate(ids);
        (!languages.is_empty()).then_some(languages)
    }
}

/// The lists in which `words` is a valid phrase: every word is in the list, the checksum holds,
/// and the words are not in list order (see [`sorted`]). Empty when the number of words is not one
/// that BIP-39 defines (12, 15, 18, 21 or 24), and when the words are [`repetitive`].
pub(super) fn validate(words: &[Ids]) -> Languages {
    let Some((entropy_bytes, checksum_bits)) = shape(words.len()) else {
        return Languages::EMPTY;
    };
    if repetitive(words) {
        return Languages::EMPTY;
    }
    Language::ALL
        .into_iter()
        .filter(|&language| {
            checksum_holds(words, language, entropy_bytes, checksum_bits)
                && !sorted(words, language)
        })
        .collect()
}

/// Bytes of entropy and bits of checksum of a phrase of `words` words: the table of the BIP-39
/// specification. `None` for any other number of words.
const fn shape(words: usize) -> Option<(usize, u32)> {
    match words {
        12 => Some((16, 4)),
        15 => Some((20, 5)),
        18 => Some((24, 6)),
        21 => Some((28, 7)),
        24 => Some((32, 8)),
        _ => None,
    }
}

/// Whether every word is in `language` and the checksum bits of the phrase equal the first bits of
/// the SHA-256 of its entropy. `entropy_bytes` and `checksum_bits` are the [`shape`] of the phrase.
///
/// The indices are fed through a small bit buffer: whole bytes of entropy go into the hash as soon
/// as they are complete, and the checksum bits stay in the buffer. The buffer is wiped when the
/// function returns, and the SHA-256 state and digest are wiped too, since all of them are made
/// from the phrase.
fn checksum_holds(
    words: &[Ids],
    language: Language,
    entropy_bytes: usize,
    checksum_bits: u32,
) -> bool {
    let mut hasher = Sha256::new();
    // Bits read but not hashed: fewer than 8 before a word is added, so at most 18 after.
    let mut buffer = Zeroizing::new(0_u32);
    let mut held = 0_u32;
    let mut hashed = 0_usize;
    for ids in words {
        let Some(word) = index(ids, language) else {
            return false;
        };
        *buffer = *buffer << 11 | u32::from(word);
        held += 11;
        while held >= 8 && hashed < entropy_bytes {
            held -= 8;
            let [.., byte] = (*buffer >> held).to_be_bytes();
            hasher.update([byte]);
            hashed += 1;
        }
        *buffer &= (1 << held) - 1;
    }
    // Every entropy byte is hashed now, and the buffer holds the `checksum_bits` checksum bits,
    // since 11 n = 8 (4 n / 3) + n / 3 bits. `checksum_bits` is 4 to 8, so the shift is 0 to 4.
    let mut digest = hasher.finalize();
    let holds = digest
        .first()
        .is_some_and(|&first| u32::from(first) >> (8 - checksum_bits) == *buffer);
    digest.as_mut_slice().zeroize();
    holds
}

/// Whether the indices of the words in `language` rise or fall strictly from word to word.
///
/// That is the order of the list itself: a copy of a wordlist, or any list of words sorted the
/// way the list is, laid out a dozen or more to a line or one per line. Such text passes the
/// checksum by chance in one window out of 16 to 256, so it is not reported. A random phrase is in
/// this order with a probability below 2 in 12!, about 1 in 240 million.
///
/// Only meaningful when every word is in `language`: an absent word compares below every index.
pub(crate) fn sorted(words: &[Ids], language: Language) -> bool {
    let rising = words
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if index(a, language) < index(b, language)));
    let falling = words
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if index(a, language) > index(b, language)));
    rising || falling
}

/// Whether the words repeat far more than a phrase's do: at most half of them are distinct, or one
/// word fills half of them.
///
/// Structured text repeats words this way: booleans and flags, values from a short list, and a
/// label before every word, such as `Word 1: … Word 2: …`, which a block reads along with the
/// phrase. So do the public test phrases made from patterned entropy, such as `abandon` eleven
/// times and `about` from sixteen zero bytes. None of them is a secret, so none is reported. A
/// phrase made from random entropy repeats that much with a probability below 1 in 10^13.
pub(crate) fn repetitive(words: &[Ids]) -> bool {
    let mut distinct = 0_usize;
    let mut most = 0_usize;
    for (at, ids) in words.iter().enumerate() {
        // Each word is counted once, at its first occurrence, with every occurrence after it.
        if words.iter().take(at).all(|other| other != ids) {
            distinct += 1;
            most = most.max(words.iter().skip(at).filter(|&other| other == ids).count());
        }
    }
    distinct * 2 <= words.len() || most * 2 >= words.len()
}
