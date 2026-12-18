//! Test data shared by the Electrum tests: Electrum's own test vectors, the version of a seed
//! found apart from the detector, and seeds made at test time.
//!
//! The reference builds Electrum's normal form of a seed as one string, with the CJK rule of
//! Electrum's `normalize_text` (one space between words, none between CJK characters), hashes it
//! in one piece and reads the version from the hash in hexadecimal, as Electrum's `is_new_seed`
//! and `calc_seed_type` do. The detector hashes the words piece by piece and reads bytes. The
//! reference is checked against every vector. The seeds the tests make are words chosen from the
//! SHA-256 of a fixed label, then raised by a nonce until they carry the version wanted, as
//! Electrum makes its seeds, so they are generated at test time and never stored.

use std::fmt::Write as _;
use std::sync::OnceLock;

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha512;

use super::{LISTS, Version};
use crate::bip39::Language;
use crate::bip39::testing::words;
use crate::testing::filler;

/// One row of `testdata/electrum/vectors.tsv`.
pub(super) struct Vector {
    /// Line of the seed in Electrum's `tests/test_mnemonic.py`.
    pub(super) line: usize,
    /// The test case: a key of `SEED_TEST_CASES` or `Test_seeds.mnemonics`.
    pub(super) case: &'static str,
    /// Electrum's type of the seed (`calc_seed_type`), empty when Electrum takes it for no seed.
    pub(super) kind: &'static str,
    /// Number of words.
    pub(super) words: usize,
    /// The seed as the test file writes it.
    pub(super) seed: &'static str,
}

/// Every vector, in the order of the file.
pub(super) fn vectors() -> &'static [Vector] {
    static VECTORS: OnceLock<Vec<Vector>> = OnceLock::new();
    VECTORS.get_or_init(|| {
        include_str!("../../testdata/electrum/vectors.tsv")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let [number, case, kind, words, seed] = line.split('\t').collect::<Vec<_>>()[..]
                else {
                    panic!("malformed vector line {line}");
                };
                Vector {
                    line: number.parse().unwrap(),
                    case,
                    kind: if kind == "-" { "" } else { kind },
                    words: words.parse().unwrap(),
                    seed,
                }
            })
            .collect()
    })
}

/// The version the detector reports for a seed of Electrum's type `kind`, if it has one.
pub(super) fn version_of(kind: &str) -> Option<Version> {
    match kind {
        "standard" => Some(Version::Standard),
        "segwit" => Some(Version::Segwit),
        "2fa" => Some(Version::TwoFactor),
        "2fa_segwit" => Some(Version::TwoFactorSegwit),
        _ => None,
    }
}

/// Electrum's type for the detector's `version`.
pub(super) const fn kind_of(version: Version) -> &'static str {
    match version {
        Version::Standard => "standard",
        Version::Segwit => "segwit",
        Version::TwoFactor => "2fa",
        Version::TwoFactorSegwit => "2fa_segwit",
    }
}

/// Every version, in Electrum's order.
pub(super) const VERSIONS: [Version; 4] = [
    Version::Standard,
    Version::Segwit,
    Version::TwoFactor,
    Version::TwoFactorSegwit,
];

/// The ranges of Electrum's `CJK_INTERVALS` (`electrum/mnemonic.py`) that hold the characters of
/// the Japanese and Chinese lists: CJK Unified Ideographs, Hiragana and Katakana.
const CJK: [(char, char); 3] = [
    ('\u{4E00}', '\u{9FFF}'),
    ('\u{3040}', '\u{309F}'),
    ('\u{30A0}', '\u{30FF}'),
];

/// Whether `c` is in one of the [`CJK`] ranges.
pub(super) fn is_cjk(c: char) -> bool {
    CJK.iter().any(|&(first, last)| (first..=last).contains(&c))
}

/// Whether `c` is one of the combining marks of the lists in NFKD form, which Electrum's normal
/// form drops: Python's `unicodedata.combining` is not zero for exactly these characters of the
/// four lists (`testdata/electrum/README.md`).
pub(super) fn is_combining(c: char) -> bool {
    ('\u{300}'..='\u{36F}').contains(&c) || c == '\u{3099}' || c == '\u{309A}'
}

/// Electrum's normal form of `words`, list words in NFKD form: the marks dropped, one space
/// between words, and none between two CJK characters (`normalize_text`).
pub(super) fn normal_form(words: &[&str]) -> String {
    let spaced = words
        .iter()
        .map(|word| {
            word.chars()
                .filter(|&c| !is_combining(c))
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(" ");
    let chars = spaced.chars().collect::<Vec<_>>();
    chars
        .iter()
        .enumerate()
        .filter(|&(at, &c)| {
            !(c == ' '
                && at > 0
                && is_cjk(chars[at - 1])
                && chars.get(at + 1).is_some_and(|&next| is_cjk(next)))
        })
        .map(|(_, &c)| c)
        .collect()
}

/// The first four hexadecimal digits of the HMAC-SHA512 of `normal`, keyed with `Seed version`.
fn hash_prefix(normal: &str) -> String {
    let hash = Hmac::<Sha512>::new_from_slice(b"Seed version")
        .unwrap()
        .chain_update(normal.as_bytes())
        .finalize()
        .into_bytes();
    hash[..2].iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").unwrap();
        hex
    })
}

/// Electrum's type of the seed made of `words`, list words in NFKD form, as `calc_seed_type`
/// gives it to a seed that is not an old one: `standard`, `segwit`, `2fa` (12 words, or 20 and
/// more), `2fa_segwit`, or empty.
pub(super) fn reference_kind(words: &[&str]) -> &'static str {
    let prefix = hash_prefix(&normal_form(words));
    if prefix.starts_with("01") {
        "standard"
    } else if prefix.starts_with("100") {
        "segwit"
    } else if prefix.starts_with("101") && (words.len() == 12 || words.len() >= 20) {
        "2fa"
    } else if prefix.starts_with("102") {
        "2fa_segwit"
    } else {
        ""
    }
}

/// The type of the seed made of `words` that the first four hexadecimal digits of its hash would
/// give it if two-factor seeds had any number of words: used to make 13-word seeds with the
/// two-factor prefix, which Electrum does not take for seeds.
pub(super) fn prefix_kind(words: &[&str]) -> &'static str {
    let prefix = hash_prefix(&normal_form(words));
    if prefix.starts_with("101") {
        "2fa"
    } else {
        reference_kind(words)
    }
}

/// A seed made at test time.
pub(super) struct Made {
    /// The list its words come from.
    pub(super) language: Language,
    /// Its words, in NFKD form.
    pub(super) words: Vec<&'static str>,
    /// Its version.
    pub(super) version: Version,
}

/// A seed of `count` words from `language`'s list whose type, by `kind_of_words`, is `kind`, made
/// as Electrum's `make_seed` makes one: a number made from `label`, written in base 2048 with its
/// least significant digit first and one word per digit (`mnemonic_encode`), raised by a nonce
/// until the words have the type wanted.
pub(super) fn make(
    label: &str,
    language: Language,
    count: usize,
    kind: &str,
    kind_of_words: fn(&[&str]) -> &'static str,
) -> Vec<&'static str> {
    let list = words(language);
    let start = filler(label, 2 * count)
        .chunks(2)
        .map(|pair| usize::from(u16::from_be_bytes([pair[0], pair[1]]) % 2048))
        .collect::<Vec<_>>();
    (1..)
        .map(|nonce: usize| {
            let mut digits = start.clone();
            let mut carry = nonce;
            for digit in &mut digits {
                carry += *digit;
                *digit = carry % 2048;
                carry /= 2048;
            }
            digits
                .into_iter()
                .map(|digit| list[digit])
                .collect::<Vec<_>>()
        })
        .find(|seed| kind_of_words(seed) == kind)
        .unwrap()
}

/// A seed of every list, length and version the detector reports: 12 and 13 words, two-factor
/// seeds 12 words only, made from labels that name them.
pub(super) fn made() -> &'static [Made] {
    static MADE: OnceLock<Vec<Made>> = OnceLock::new();
    MADE.get_or_init(|| {
        let mut made = Vec::new();
        for language in LISTS {
            for count in [12, 13] {
                for version in VERSIONS {
                    if version == Version::TwoFactor && count != 12 {
                        continue;
                    }
                    let kind = kind_of(version);
                    let label = format!("electrum seed {} {count} {kind}", language.name());
                    made.push(Made {
                        language,
                        words: make(&label, language, count, kind, reference_kind),
                        version,
                    });
                }
            }
        }
        made
    })
}
