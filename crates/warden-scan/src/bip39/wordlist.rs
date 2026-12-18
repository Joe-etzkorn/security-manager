//! The ten official BIP-39 wordlists, and the normalization that matches a word of a text against
//! them.
//!
//! The lists are the files `bip-0039/<name>.txt` of `bitcoin/bips`, embedded at build time and
//! pinned by SHA-256 in DT-wordlists (`data/bip39/README.md` records where they come from). They
//! are in NFKD form, as BIP-39 specifies: an accented Latin letter or a voiced kana is a base
//! letter followed by a combining mark, and a Korean syllable is spelled in conjoining jamo. Text
//! is usually typed in NFC, so a word of a text is lower-cased and decomposed before it is looked
//! up. Only the decompositions the lists need are applied: seven accented Latin letters, 24 voiced
//! and semi-voiced hiragana, and the Hangul syllables, which decompose by the algorithm of the
//! Unicode Standard §3.12. DT-wordlists proves that this turns the NFC form of every list word,
//! and its upper-case form, back into the word.

#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::HashMap;
use std::sync::OnceLock;

use zeroize::Zeroizing;

/// Number of official lists.
pub(crate) const LANGUAGES: usize = 10;

/// Length in bytes of the longest list word in NFKD form, a Korean word of 11 jamo. A word of a
/// text whose normalized form is longer is in no list, so it is not looked up.
pub(crate) const MAX_WORD_BYTES: usize = 33;

/// A word's index in each list, [`ABSENT`] where the list does not hold it.
pub(crate) type Ids = [u16; LANGUAGES];

/// Index of a word that a list does not hold.
pub(crate) const ABSENT: u16 = u16::MAX;

/// Combining grave accent.
const GRAVE: char = '\u{300}';
/// Combining acute accent.
const ACUTE: char = '\u{301}';
/// Combining tilde.
const TILDE: char = '\u{303}';
/// Combining kana voiced sound mark (dakuten).
const VOICED: char = '\u{3099}';
/// Combining kana semi-voiced sound mark (handakuten).
const SEMI_VOICED: char = '\u{309A}';

/// An official BIP-39 wordlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Language {
    /// `english.txt`.
    English,
    /// `japanese.txt`.
    Japanese,
    /// `korean.txt`.
    Korean,
    /// `spanish.txt`.
    Spanish,
    /// `chinese_simplified.txt`.
    ChineseSimplified,
    /// `chinese_traditional.txt`.
    ChineseTraditional,
    /// `french.txt`.
    French,
    /// `italian.txt`.
    Italian,
    /// `czech.txt`.
    Czech,
    /// `portuguese.txt`.
    Portuguese,
}

impl Language {
    /// Every list, in the order of the BIP-39 specification.
    pub const ALL: [Self; LANGUAGES] = [
        Self::English,
        Self::Japanese,
        Self::Korean,
        Self::Spanish,
        Self::ChineseSimplified,
        Self::ChineseTraditional,
        Self::French,
        Self::Italian,
        Self::Czech,
        Self::Portuguese,
    ];

    /// The list's name, as in its file name: `english`, `chinese_simplified` and so on.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::English => "english",
            Self::Japanese => "japanese",
            Self::Korean => "korean",
            Self::Spanish => "spanish",
            Self::ChineseSimplified => "chinese_simplified",
            Self::ChineseTraditional => "chinese_traditional",
            Self::French => "french",
            Self::Italian => "italian",
            Self::Czech => "czech",
            Self::Portuguese => "portuguese",
        }
    }

    /// The list file: 2048 words in list order, one per line, each followed by a line feed.
    pub(super) const fn list(self) -> &'static str {
        match self {
            Self::English => include_str!("../../data/bip39/english.txt"),
            Self::Japanese => include_str!("../../data/bip39/japanese.txt"),
            Self::Korean => include_str!("../../data/bip39/korean.txt"),
            Self::Spanish => include_str!("../../data/bip39/spanish.txt"),
            Self::ChineseSimplified => include_str!("../../data/bip39/chinese_simplified.txt"),
            Self::ChineseTraditional => include_str!("../../data/bip39/chinese_traditional.txt"),
            Self::French => include_str!("../../data/bip39/french.txt"),
            Self::Italian => include_str!("../../data/bip39/italian.txt"),
            Self::Czech => include_str!("../../data/bip39/czech.txt"),
            Self::Portuguese => include_str!("../../data/bip39/portuguese.txt"),
        }
    }

    /// The list's position in [`Language::ALL`] and in [`Ids`].
    const fn position(self) -> usize {
        self as usize
    }

    /// The list's bit in a [`Languages`] set.
    const fn bit(self) -> u16 {
        1 << self.position()
    }
}

/// A set of [`Language`]s.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Languages(u16);

impl Languages {
    /// The empty set.
    pub const EMPTY: Self = Self(0);

    /// Whether `language` is in the set.
    #[must_use]
    pub const fn contains(self, language: Language) -> bool {
        self.0 & language.bit() != 0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The set with `language` added.
    #[must_use]
    pub const fn with(self, language: Language) -> Self {
        Self(self.0 | language.bit())
    }

    /// The languages in the set, in the order of [`Language::ALL`].
    pub fn iter(self) -> impl Iterator<Item = Language> {
        Language::ALL
            .into_iter()
            .filter(move |&language| self.contains(language))
    }
}

impl FromIterator<Language> for Languages {
    fn from_iter<I: IntoIterator<Item = Language>>(languages: I) -> Self {
        languages.into_iter().fold(Self::EMPTY, Self::with)
    }
}

impl fmt::Debug for Languages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// The index in `language` of the word with these [`Ids`], or `None` when that list does not hold
/// it.
pub(crate) fn index(ids: &Ids, language: Language) -> Option<u16> {
    ids.get(language.position())
        .copied()
        .filter(|&index| index != ABSENT)
}

/// The word at `index` in `language`'s list, in NFKD form, or `None` past the end of the list.
pub(crate) fn word(language: Language, index: u16) -> Option<&'static str> {
    words(language).get(usize::from(index)).copied()
}

/// The words of `language`'s list in list order, built on first use of each list.
fn words(language: Language) -> &'static [&'static str] {
    static WORDS: [OnceLock<Vec<&'static str>>; LANGUAGES] = [const { OnceLock::new() }; LANGUAGES];
    WORDS.get(language.position()).map_or(&[], |words| {
        words
            .get_or_init(|| language.list().lines().collect())
            .as_slice()
    })
}

/// The [`Ids`] of a word already in list form, or `None` when no list holds it.
fn lookup(word: &str) -> Option<Ids> {
    table().get(word).copied()
}

/// Every word of every list with its [`Ids`], built on first use.
fn table() -> &'static HashMap<&'static str, Ids> {
    static TABLE: OnceLock<HashMap<&'static str, Ids>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let lists = Language::ALL.map(|language| {
            language
                .list()
                .lines()
                .zip(0_u16..)
                .collect::<HashMap<_, _>>()
        });
        let mut table = HashMap::new();
        for list in &lists {
            for &word in list.keys() {
                table.entry(word).or_insert_with(|| {
                    lists
                        .each_ref()
                        .map(|other| other.get(word).copied().unwrap_or(ABSENT))
                });
            }
        }
        table
    })
}

/// Turns a word of a text into list form, one character at a time, and looks it up.
///
/// The buffer may hold a word of a recovery phrase, so it is wiped when the normalizer is
/// dropped. It is allocated once with room for [`MAX_WORD_BYTES`] and never grows past that, so it
/// is never reallocated and leaves no copy behind.
pub(crate) struct Normalizer {
    /// The word so far, in list form.
    word: Zeroizing<String>,
    /// The word is longer than any list word.
    too_long: bool,
}

impl Normalizer {
    /// An empty normalizer.
    pub(crate) fn new() -> Self {
        Self {
            word: Zeroizing::new(String::with_capacity(MAX_WORD_BYTES)),
            too_long: false,
        }
    }

    /// Starts a new word.
    pub(crate) fn clear(&mut self) {
        self.word.clear();
        self.too_long = false;
    }

    /// Adds the next character of the word: lower-cased, then decomposed.
    pub(crate) fn push(&mut self, c: char) {
        if c.is_ascii() {
            self.put(c.to_ascii_lowercase());
        } else {
            for lower in c.to_lowercase() {
                self.decompose(lower);
            }
        }
    }

    /// The [`Ids`] of the word, or `None` when no list holds it.
    pub(crate) fn lookup(&self) -> Option<Ids> {
        if self.too_long {
            None
        } else {
            lookup(&self.word)
        }
    }

    /// Adds `c` decomposed as the lists need.
    fn decompose(&mut self, c: char) {
        if let Some((lead, vowel, tail)) = hangul(c) {
            self.put(lead);
            self.put(vowel);
            if let Some(tail) = tail {
                self.put(tail);
            }
        } else if let Some((base, mark)) = decomposition(c) {
            self.put(base);
            self.put(mark);
        } else {
            self.put(c);
        }
    }

    /// Adds `c` unless the word would grow past [`MAX_WORD_BYTES`]; the word is then too long
    /// for every list.
    fn put(&mut self, c: char) {
        if self.word.len() + c.len_utf8() > MAX_WORD_BYTES {
            self.too_long = true;
        } else {
            self.word.push(c);
        }
    }
}

/// The canonical decomposition of a precomposed character found in the NFC form of a list word,
/// other than a Hangul syllable: the accented letters of the Spanish and French lists and the
/// voiced kana of the Japanese list. No list word holds the decomposition of any other character,
/// so the table needs no other entry.
pub(super) const fn decomposition(c: char) -> Option<(char, char)> {
    Some(match c {
        '\u{E1}' => ('a', ACUTE),                // á
        '\u{E8}' => ('e', GRAVE),                // è
        '\u{E9}' => ('e', ACUTE),                // é
        '\u{ED}' => ('i', ACUTE),                // í
        '\u{F1}' => ('n', TILDE),                // ñ
        '\u{F3}' => ('o', ACUTE),                // ó
        '\u{FA}' => ('u', ACUTE),                // ú
        '\u{304C}' => ('\u{304B}', VOICED),      // が
        '\u{304E}' => ('\u{304D}', VOICED),      // ぎ
        '\u{3050}' => ('\u{304F}', VOICED),      // ぐ
        '\u{3052}' => ('\u{3051}', VOICED),      // げ
        '\u{3054}' => ('\u{3053}', VOICED),      // ご
        '\u{3056}' => ('\u{3055}', VOICED),      // ざ
        '\u{3058}' => ('\u{3057}', VOICED),      // じ
        '\u{305A}' => ('\u{3059}', VOICED),      // ず
        '\u{305C}' => ('\u{305B}', VOICED),      // ぜ
        '\u{305E}' => ('\u{305D}', VOICED),      // ぞ
        '\u{3060}' => ('\u{305F}', VOICED),      // だ
        '\u{3065}' => ('\u{3064}', VOICED),      // づ
        '\u{3067}' => ('\u{3066}', VOICED),      // で
        '\u{3069}' => ('\u{3068}', VOICED),      // ど
        '\u{3070}' => ('\u{306F}', VOICED),      // ば
        '\u{3071}' => ('\u{306F}', SEMI_VOICED), // ぱ
        '\u{3073}' => ('\u{3072}', VOICED),      // び
        '\u{3074}' => ('\u{3072}', SEMI_VOICED), // ぴ
        '\u{3076}' => ('\u{3075}', VOICED),      // ぶ
        '\u{3077}' => ('\u{3075}', SEMI_VOICED), // ぷ
        '\u{3079}' => ('\u{3078}', VOICED),      // べ
        '\u{307A}' => ('\u{3078}', SEMI_VOICED), // ぺ
        '\u{307C}' => ('\u{307B}', VOICED),      // ぼ
        '\u{307D}' => ('\u{307B}', SEMI_VOICED), // ぽ
        _ => return None,
    })
}

/// First precomposed Hangul syllable, U+AC00.
const SYLLABLE_BASE: u32 = 0xAC00;
/// First leading consonant jamo, U+1100.
const LEAD_BASE: u32 = 0x1100;
/// First vowel jamo, U+1161.
const VOWEL_BASE: u32 = 0x1161;
/// One before the first trailing consonant jamo, U+11A7: tail index 0 means no tail.
const TAIL_BASE: u32 = 0x11A7;
/// Number of vowels.
const VOWELS: u32 = 21;
/// Number of tails, the empty tail included.
const TAILS: u32 = 28;
/// Number of syllables with the same leading consonant.
const PER_LEAD: u32 = VOWELS * TAILS;
/// Number of precomposed syllables.
const SYLLABLES: u32 = 19 * PER_LEAD;

/// The jamo of a precomposed Hangul syllable (the Unicode Standard §3.12): leading consonant,
/// vowel and the trailing consonant if there is one. `None` for any other character.
fn hangul(c: char) -> Option<(char, char, Option<char>)> {
    let syllable = u32::from(c).checked_sub(SYLLABLE_BASE)?;
    if syllable >= SYLLABLES {
        return None;
    }
    let lead = char::from_u32(LEAD_BASE + syllable / PER_LEAD)?;
    let vowel = char::from_u32(VOWEL_BASE + syllable % PER_LEAD / TAILS)?;
    let tail = match syllable % TAILS {
        0 => None,
        index => Some(char::from_u32(TAIL_BASE + index)?),
    };
    Some((lead, vowel, tail))
}
