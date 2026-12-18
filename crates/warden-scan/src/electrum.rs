//! Electrum seeds written down in text (UT-DET-electrum, `THREAT_MODEL.md` T14).
//!
//! Electrum, a Bitcoin wallet, makes seeds of its own rather than BIP-39 phrases. Since its
//! version 2.0 a seed is a few words whose hash starts with a version number, and it has no other
//! checksum. [`find`] reports every seed of 12 or 13 words from the English, Spanish, Japanese or
//! Chinese (simplified) list whose hash starts with one of Electrum's version numbers. A finding
//! says where the seed is, how many words it has, which kind of wallet it restores and which list
//! it is from; it never holds a word of it.
//!
//! # Seeds
//!
//! Electrum's seed version system (`electrum/mnemonic.py` of spesmilo/electrum) normalizes a seed
//! (NFKD, lower case, combining marks removed, one space between words and none between CJK
//! characters) and hashes it with HMAC-SHA512 keyed with `Seed version`. The hash, in hexadecimal,
//! starts with the version: `01` for a standard wallet, `100` segwit, `101` two-factor and `102`
//! two-factor segwit. Electrum takes a seed with the two-factor prefix for one only when it has 12
//! words, or 20 and more.
//!
//! Electrum makes 12-word seeds from its English list by default; its tests also hold a 13-word
//! standard seed and seeds from its Spanish, Japanese and Chinese lists. Those four lists are the
//! BIP-39 lists of the same names, word for word, and no two of them share a word. The words are
//! read as the BIP-39 detector reads them ([`crate::bip39`]): the same words, the same
//! normalization and the same four layouts.
//! A line, block or column of 12 to 14 list words is checked in windows of 13 words, then 12, and
//! one of 15 in windows of 13, so up to two list words next to a seed do not hide it; a numbered
//! layout is checked from word 1 for the same lengths. A window is hashed in Electrum's normal
//! form, built from the list words themselves: their marks removed, joined with a space for the
//! English and Spanish lists and with nothing for the Japanese and Chinese ones.
//!
//! # Checks
//!
//! A version is 8 or 12 bits, so words that are not a seed start with one by chance 19 times in
//! 4096 for 12 words and 18 times for 13, about one time in 216 and one in 228. As in the BIP-39
//! detector, two kinds of window are not reported even then: words in list order, rising or
//! falling, and words that repeat, at most half of them distinct or one word filling half of them.
//! A seed made from random entropy takes either form with a probability below 1 in 200 million. Of
//! two valid candidates that overlap, the one with more words is kept, then the one whose layout
//! comes first.
//!
//! The BIP-39 detector reads the same words: a 12-word BIP-39 phrase starts with a version by
//! chance one time in 216, and Electrum has not always kept its seeds from being BIP-39 phrases
//! too, so both detectors may report the same words.
//!
//! # Limits
//!
//! Not found (`THREAT_MODEL.md` §15.1, G29): seeds from before Electrum 2.0, which come from
//! another list and carry no version; two-factor seeds from before Electrum 2.7, of 20 words or
//! more; seeds from Electrum's Portuguese list, which is not the BIP-39 one; seeds of any other
//! length; Spanish words written without their accents and Japanese or Chinese seeds written
//! without separators, which Electrum accepts since its normal form drops both; and what the BIP-39
//! detector does not find in its layouts.
//!
//! Electrum reads 12 or 24 words that are all in its old list as an old seed before it looks for a
//! version. 861 of the 2048 English words are in that list, so 12 random English words are all in
//! it about 3 times in 100,000. Electrum's `make_seed` skips such words; the detector, which does
//! not hold the old list, reports them with the version their hash carries, if any.
//!
//! Exactly 12 to 15 list words in random order, on a line, one per line or numbered, are a false
//! positive when a window of them carries a version by chance. A run has one to five windows, so
//! between about one run in 228 and one in 44 is reported (`THREAT_MODEL.md` §15.2).
//!
//! # Memory
//!
//! The text belongs to the caller. The detector wipes what it derives from it: the word being
//! normalized and the word indices of every candidate, as the BIP-39 detector does, and the HMAC
//! state and hash of every window. No buffer holds a seed: the hash takes the list words one by
//! one.

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use hmac::digest::Key;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha512;
use zeroize::{Zeroize as _, ZeroizeOnDrop};

use crate::bip39::Language;
use crate::bip39::checksum::{repetitive, sorted};
use crate::bip39::scan::{self, Check, is_mark};
use crate::bip39::wordlist::{Ids, index, word};
use crate::location::Location;

/// The kind of wallet an Electrum seed restores, read from its version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// Version `0x01`: a standard wallet, P2PKH or multisig P2SH.
    Standard,
    /// Version `0x100`: a segwit wallet, P2WPKH or P2WSH.
    Segwit,
    /// Version `0x101`: a two-factor wallet. Only a 12-word seed is reported with it.
    TwoFactor,
    /// Version `0x102`: a two-factor segwit wallet.
    TwoFactorSegwit,
}

/// An Electrum seed found in a text. It holds where the seed is, its version and the list it is
/// from, never a word of it, so it can be logged and reported as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Seed {
    /// The kind of wallet the seed restores.
    pub version: Version,
    /// The list that holds every word of the seed: English, Spanish, Japanese or Chinese
    /// (simplified). The four lists share no word, so it is the only one.
    pub language: Language,
    /// Number of words: 12 or 13.
    pub words: usize,
    /// From the first character of the seed's earliest word to the last character of its latest.
    pub location: Location,
}

/// Every Electrum seed in `text`, in text order. The seeds do not overlap.
#[must_use]
pub fn find(text: &str) -> Vec<Seed> {
    scan::find(text, SeedVersion)
        .into_iter()
        .map(|finding| {
            let (version, language) = finding.valid;
            Seed {
                version,
                language,
                words: finding.words,
                location: finding.location,
            }
        })
        .collect()
}

/// The lists Electrum makes seeds from that are BIP-39 lists. No two of them share a word.
const LISTS: [Language; 4] = [
    Language::English,
    Language::Spanish,
    Language::Japanese,
    Language::ChineseSimplified,
];

/// The check of the Electrum detector: a candidate is a seed of 12 or 13 words whose hash starts
/// with a version, and that is neither in list order nor repetitive.
struct SeedVersion;

impl Check for SeedVersion {
    type Valid = (Version, Language);

    /// 13 words, then 12, wherever they fit with up to two list words to spare.
    fn lengths(&self, words: usize) -> &'static [usize] {
        match words {
            12 => &[12],
            13 | 14 => &[13, 12],
            15 => &[13],
            _ => &[],
        }
    }

    /// The version of the words and the list of [`LISTS`] that holds every word, unless the words
    /// repeat or are in the order of that list.
    fn check(&self, ids: &[Ids]) -> Option<(Version, Language)> {
        if repetitive(ids) {
            return None;
        }
        let language = LISTS
            .into_iter()
            .find(|&language| ids.iter().all(|ids| index(ids, language).is_some()))?;
        if sorted(ids, language) {
            return None;
        }
        Some((version(ids, language)?, language))
    }
}

/// The version of the words with these indices in `language`'s list, or `None` when a word is not
/// in that list or the hash of their normal form starts with no version for that many words.
///
/// Electrum hashes the normal form of a seed (see the module documentation). For words of the
/// lists that is each list word without its combining marks, joined with a space in the English
/// and Spanish lists and with nothing in the Japanese and Chinese ones, whose words are all CJK
/// characters. The HMAC takes the pieces of each word between its marks one after the other, so
/// the normal form is never written to a buffer. The HMAC state, as secret as the words it took, is
/// wiped on drop, and the hash is wiped once its first bytes are read.
fn version(ids: &[Ids], language: Language) -> Option<Version> {
    let mut state = hmac();
    let separator: &[u8] = if matches!(language, Language::English | Language::Spanish) {
        b" "
    } else {
        b""
    };
    for (at, ids) in ids.iter().enumerate() {
        let word = word(language, index(ids, language)?)?;
        if at > 0 {
            state.update(separator);
        }
        for piece in word.split(is_mark) {
            state.update(piece.as_bytes());
        }
    }
    let mut hash = state.finalize().into_bytes();
    let version = read(&hash, ids.len());
    hash.as_mut_slice().zeroize();
    version
}

/// The version that a hash starting with `hash` gives a seed of `words` words.
///
/// The hexadecimal prefixes `01`, `100`, `101` and `102` are the first byte `0x01`, or the first
/// byte `0x10` and a second byte whose high nibble is 0, 1 or 2. Electrum takes a seed with the
/// two-factor prefix for one only when it has 12 words, or 20 and more, which this detector does
/// not read.
fn read(hash: &[u8], words: usize) -> Option<Version> {
    match hash {
        [0x01, ..] => Some(Version::Standard),
        [0x10, second, ..] => match second >> 4 {
            0 => Some(Version::Segwit),
            1 if words == 12 => Some(Version::TwoFactor),
            2 => Some(Version::TwoFactorSegwit),
            _ => None,
        },
        _ => None,
    }
}

/// A fresh HMAC-SHA512 state keyed with `Seed version`, the key of Electrum's seed version system.
///
/// RFC 2104 §2 pads a key shorter than the block of the hash with zeros, so the key is handed over
/// already padded to the 128-byte block of SHA-512, and the constructor that cannot fail serves.
/// The key is public; the state becomes secret once it takes words.
fn hmac() -> Hmac<Sha512> {
    let mut key = Key::<Hmac<Sha512>>::default();
    for (slot, byte) in key.iter_mut().zip(b"Seed version") {
        *slot = *byte;
    }
    Hmac::<Sha512>::new(&key)
}

// The HMAC state holds SHA-512 states that took the words of a window, so it is as secret as
// they are. `Hmac` implements no `Drop` of its own: the SHA-512 cores and the block buffer inside
// it wipe themselves when the `zeroize` feature of `sha2` is on. `Sha512` is built from the same
// core and buffer types and is `ZeroizeOnDrop` only when both wipe themselves, so the build stops
// here if that feature is ever turned off.
const _: () = wiped_on_drop::<Sha512>();

/// Accepts only types that wipe themselves on drop.
const fn wiped_on_drop<T: ZeroizeOnDrop>() {}
