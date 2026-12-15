//! Test data shared by the BIP-39 tests: the test vectors, the lists, an encoder that turns
//! entropy into a phrase, and the true-positive corpus.
//!
//! The encoder works bit by bit, independently of the packing in `checksum`, and is checked
//! against every vector of the reference implementation, so tests can make phrases from entropy
//! they choose. It only ever encodes test entropy: the patterned entropy of the vectors, or the
//! SHA-256 of a fixed label, so the phrases it makes are generated at test time and never stored.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use sha2::{Digest as _, Sha256};

use super::wordlist::{Ids, LANGUAGES, Language, Languages, Normalizer, decomposition};

/// One row of `testdata/bip39/vectors.tsv`.
pub(super) struct Vector {
    /// The list the phrase was made from.
    pub(super) language: Language,
    /// The entropy the phrase encodes.
    pub(super) entropy: Vec<u8>,
    /// The phrase as the reference implementation writes it (words separated by U+3000 for
    /// Japanese, by a space otherwise).
    pub(super) phrase: &'static str,
    /// Every list in which the reference implementation finds the phrase valid.
    pub(super) valid_in: Languages,
}

impl Vector {
    /// The words of the phrase, in NFKD form.
    pub(super) fn words(&self) -> Vec<&'static str> {
        self.phrase.split_whitespace().collect()
    }

    /// Whether at most half of the words are distinct, which the detector does not report: the
    /// vectors made from all-zero or all-one entropy, and those of 18 words or more made from a
    /// repeated byte. The 12- and 15-word vectors made from a repeated byte keep enough distinct
    /// words.
    pub(super) fn patterned(&self) -> bool {
        let words = self.words();
        words.iter().collect::<HashSet<_>>().len() * 2 <= words.len()
    }
}

/// The list named `name`.
pub(super) fn language(name: &str) -> Language {
    Language::ALL
        .into_iter()
        .find(|language| language.name() == name)
        .unwrap_or_else(|| panic!("unknown list {name}"))
}

/// Every vector: the official ones of `python-mnemonic` and the ones made with it for 15 and 21
/// words (`testdata/bip39/README.md`).
pub(super) fn vectors() -> &'static [Vector] {
    static VECTORS: OnceLock<Vec<Vector>> = OnceLock::new();
    VECTORS.get_or_init(|| {
        include_str!("../../testdata/bip39/vectors.tsv")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let [name, _origin, entropy, phrase, valid_in] =
                    line.split('\t').collect::<Vec<_>>()[..]
                else {
                    panic!("malformed vector line {line}");
                };
                Vector {
                    language: language(name),
                    entropy: (0..entropy.len())
                        .step_by(2)
                        .map(|at| u8::from_str_radix(&entropy[at..at + 2], 16).unwrap())
                        .collect(),
                    phrase,
                    valid_in: valid_in.split(',').map(language).collect(),
                }
            })
            .collect()
    })
}

/// The words of `language`'s list, in list order.
pub(super) fn words(language: Language) -> Vec<&'static str> {
    language.list().lines().collect()
}

/// The word at `index` in `language`'s list.
pub(super) fn word(language: Language, index: usize) -> &'static str {
    words(language)[index]
}

/// The index of each word in each list.
fn positions() -> &'static [HashMap<&'static str, usize>; LANGUAGES] {
    static POSITIONS: OnceLock<[HashMap<&'static str, usize>; LANGUAGES]> = OnceLock::new();
    POSITIONS.get_or_init(|| {
        Language::ALL.map(|language| words(language).into_iter().zip(0..).collect())
    })
}

/// The index of `word` in `language`'s list, if the list holds it.
fn find_position(language: Language, word: &str) -> Option<usize> {
    positions()[language as usize].get(word).copied()
}

/// The index of `word` in `language`'s list.
pub(super) fn position(language: Language, word: &str) -> usize {
    find_position(language, word)
        .unwrap_or_else(|| panic!("{word} is not in the {} list", language.name()))
}

/// The lists in which `phrase` (words in NFKD form) is a valid BIP-39 phrase, found apart from the
/// detector: the words' indices are read back into entropy, and the phrase is valid when encoding
/// that entropy gives the phrase again. The detector's own filters (list order, repetition) do not
/// apply here.
pub(super) fn reference_languages(phrase: &[&str]) -> Languages {
    if !matches!(phrase.len(), 12 | 15 | 18 | 21 | 24) {
        return Languages::EMPTY;
    }
    Language::ALL
        .into_iter()
        .filter(|&language| {
            let Some(indices) = phrase
                .iter()
                .map(|word| find_position(language, word))
                .collect::<Option<Vec<_>>>()
            else {
                return false;
            };
            let bits = indices
                .iter()
                .flat_map(|&index| (0..11).rev().map(move |at| u8::from(index >> at & 1 == 1)))
                .collect::<Vec<_>>();
            let entropy = bits[..phrase.len() * 32 / 3]
                .chunks(8)
                .map(|byte| byte.iter().fold(0, |value, &bit| value << 1 | bit))
                .collect::<Vec<_>>();
            encode(&entropy, language) == phrase
        })
        .collect()
}

/// A phrase the detector must find, with the lists it is valid in.
#[derive(Clone)]
pub(super) struct Case {
    /// The list the phrase was made from.
    pub(super) language: Language,
    /// The words, in NFKD form.
    pub(super) words: Vec<&'static str>,
    /// Every list in which the phrase is valid.
    pub(super) valid_in: Languages,
}

/// Three phrases for every list and length, made at test time from the SHA-256 of a label, so
/// every length has phrases made from random-looking entropy (every 21-word vector is
/// [`Vector::patterned`]).
pub(super) fn generated() -> &'static [Case] {
    static GENERATED: OnceLock<Vec<Case>> = OnceLock::new();
    GENERATED.get_or_init(|| {
        let mut generated = Vec::new();
        for language in Language::ALL {
            for count in [12, 15, 18, 21, 24] {
                for seed in 0..3 {
                    let label =
                        format!("warden-scan test phrase {} {count} {seed}", language.name());
                    let entropy = &Sha256::digest(label.as_bytes())[..count * 4 / 3];
                    let words = encode(entropy, language);
                    let valid_in = reference_languages(&words);
                    generated.push(Case {
                        language,
                        words,
                        valid_in,
                    });
                }
            }
        }
        generated
    })
}

/// The true-positive corpus: every vector that is not [`Vector::patterned`], then the
/// [`generated`] phrases.
pub(super) fn corpus() -> &'static [Case] {
    static CORPUS: OnceLock<Vec<Case>> = OnceLock::new();
    CORPUS.get_or_init(|| {
        vectors()
            .iter()
            .filter(|vector| !vector.patterned())
            .map(|vector| Case {
                language: vector.language,
                words: vector.words(),
                valid_in: vector.valid_in,
            })
            .chain(generated().iter().cloned())
            .collect()
    })
}

/// The corpus phrases of `count` words in `language`.
pub(super) fn corpus_of(language: Language, count: usize) -> Vec<&'static Case> {
    corpus()
        .iter()
        .filter(|case| case.language == language && case.words.len() == count)
        .collect()
}

/// The phrase that encodes `entropy` (16 to 32 bytes, a multiple of 4) in `language`'s list:
/// the entropy bits, then the first `bits / 32` bits of its SHA-256, read eleven at a time.
pub(super) fn encode(entropy: &[u8], language: Language) -> Vec<&'static str> {
    assert!(matches!(entropy.len(), 16 | 20 | 24 | 28 | 32));
    let list = words(language);
    let digest = Sha256::digest(entropy);
    let bit = |bytes: &[u8], at: usize| bytes[at / 8] >> (7 - at % 8) & 1;
    let bits = (0..entropy.len() * 8)
        .map(|at| bit(entropy, at))
        .chain((0..entropy.len() / 4).map(|at| bit(&digest, at)))
        .collect::<Vec<_>>();
    bits.chunks(11)
        .map(|chunk| {
            list[chunk
                .iter()
                .fold(0, |index, &bit| index << 1 | usize::from(bit))]
        })
        .collect()
}

/// The indices in every list of each of `words`, found as the scanner finds them.
pub(super) fn ids(words: &[&str]) -> Vec<Ids> {
    words
        .iter()
        .map(|word| {
            let mut normalizer = Normalizer::new();
            word.chars().for_each(|c| normalizer.push(c));
            normalizer
                .lookup()
                .unwrap_or_else(|| panic!("{word} is in no list"))
        })
        .collect()
}

/// The NFC form of a list word, built from the inverse of the decompositions the normalizer
/// applies: a base letter and a mark become the precomposed letter, and conjoining jamo become a
/// syllable (the Unicode Standard §3.12, written out here apart from the normalizer). DT-wordlists
/// checks the result against Python's NFC of every list.
pub(super) fn compose(word: &str) -> String {
    let inverse = ('\u{C0}'..='\u{FF}')
        .chain('\u{3040}'..='\u{309F}')
        .filter_map(|c| decomposition(c).map(|pair| (pair, c)))
        .collect::<HashMap<_, _>>();
    let mut composed: Vec<char> = Vec::new();
    for c in word.chars() {
        let code = u32::from(c);
        let Some(last) = composed.last_mut() else {
            composed.push(c);
            continue;
        };
        let previous = u32::from(*last);
        if let Some(&precomposed) = inverse.get(&(*last, c)) {
            *last = precomposed;
        } else if (0x1100..=0x1112).contains(&previous) && (0x1161..=0x1175).contains(&code) {
            *last =
                char::from_u32(0xAC00 + (previous - 0x1100) * 588 + (code - 0x1161) * 28).unwrap();
        } else if (0xAC00..=0xD7A3).contains(&previous)
            && (previous - 0xAC00) % 28 == 0
            && (0x11A8..=0x11C2).contains(&code)
        {
            *last = char::from_u32(previous + code - 0x11A7).unwrap();
        } else {
            composed.push(c);
        }
    }
    composed.into_iter().collect()
}
