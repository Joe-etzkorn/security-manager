//! DT-wordlists (`THREAT_MODEL.md` T14): the ten lists are the pinned files, have the shape the
//! detector relies on, and every list word in NFC, NFKD and upper case normalizes back to itself
//! and looks up to its own index.

use std::collections::{HashMap, HashSet};

use sha2::{Digest as _, Sha256};

use super::super::scan::is_word_char;
use super::super::testing::{compose, words};
use super::*;

/// SHA-256 of each list file, as recorded in `data/bip39/README.md`.
const LIST_SHA256: [(Language, &str); LANGUAGES] = [
    (
        Language::English,
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
    ),
    (
        Language::Japanese,
        "2eed0aef492291e061633d7ad8117f1a2b03eb80a29d0e4e3117ac2528d05ffd",
    ),
    (
        Language::Korean,
        "9e95f86c167de88f450f0aaf89e87f6624a57f973c67b516e338e8e8b8897f60",
    ),
    (
        Language::Spanish,
        "46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b",
    ),
    (
        Language::ChineseSimplified,
        "5c5942792bd8340cb8b27cd592f1015edf56a8c5b26276ee18a482428e7c5726",
    ),
    (
        Language::ChineseTraditional,
        "417b26b3d8500a4ae3d59717d7011952db6fc2fb84b807f3f94ac734e89c1b5f",
    ),
    (
        Language::French,
        "ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59",
    ),
    (
        Language::Italian,
        "d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2",
    ),
    (
        Language::Czech,
        "7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc",
    ),
    (
        Language::Portuguese,
        "2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f",
    ),
];

/// SHA-256 of each list file converted to NFC by Python's `unicodedata.normalize`. The lists
/// whose NFC form is the file itself are pure ASCII or CJK.
const NFC_SHA256: [(Language, &str); LANGUAGES] = [
    (
        Language::English,
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
    ),
    (
        Language::Japanese,
        "c58cb719f782910cfcedb6ab64dc506322bd7ce4f7cede5a0563ac06d3d5c884",
    ),
    (
        Language::Korean,
        "4e9e6759fceb0235d6c46f0364c1c2ce541521001a9add34049aa47500872ddf",
    ),
    (
        Language::Spanish,
        "0c639b0d58b6e56c18dcf418017ff341418a129e45fbf303361e8569edb02efe",
    ),
    (
        Language::ChineseSimplified,
        "5c5942792bd8340cb8b27cd592f1015edf56a8c5b26276ee18a482428e7c5726",
    ),
    (
        Language::ChineseTraditional,
        "417b26b3d8500a4ae3d59717d7011952db6fc2fb84b807f3f94ac734e89c1b5f",
    ),
    (
        Language::French,
        "431c1d074225d2b7e82db857d7c3ea58051df546e7c8b74c1f6dcab36351fd56",
    ),
    (
        Language::Italian,
        "d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2",
    ),
    (
        Language::Czech,
        "7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc",
    ),
    (
        Language::Portuguese,
        "2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f",
    ),
];

/// Lower-case hexadecimal SHA-256 of `text`.
fn sha256(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `word` normalized as the detector does, or `None` when it is longer than any list word.
fn normalize(word: &str) -> Option<String> {
    let mut normalizer = Normalizer::new();
    normalizer.clear();
    word.chars().for_each(|c| normalizer.push(c));
    (!normalizer.too_long).then(|| normalizer.word.to_string())
}

#[test]
fn the_lists_are_the_pinned_files() {
    for (language, expected) in LIST_SHA256 {
        assert_eq!(sha256(language.list()), expected, "{}", language.name());
    }
}

#[test]
fn the_lists_compose_to_their_nfc_form() {
    for (language, expected) in NFC_SHA256 {
        let nfc = words(language)
            .into_iter()
            .map(|word| compose(word) + "\n")
            .collect::<String>();
        assert_eq!(sha256(&nfc), expected, "{}", language.name());
    }
}

#[test]
fn every_list_has_2048_distinct_lowercase_words_one_per_line() {
    let mut longest = 0;
    for language in Language::ALL {
        let list = language.list();
        assert!(
            list.ends_with('\n') && !list.contains('\r'),
            "{}",
            language.name()
        );
        let listed = words(language);
        assert_eq!(listed.len(), 2048, "{}", language.name());
        assert_eq!(
            listed.iter().collect::<HashSet<_>>().len(),
            2048,
            "{}",
            language.name()
        );
        for word in listed {
            assert!(!word.is_empty() && word.chars().all(is_word_char), "{word}");
            assert_eq!(word.to_lowercase(), word);
            assert!(word.len() <= MAX_WORD_BYTES, "{word}");
            longest = longest.max(word.len());
        }
    }
    assert_eq!(longest, MAX_WORD_BYTES);
}

#[test]
fn every_word_looks_up_to_its_index_in_every_list_that_holds_it() {
    let lists = Language::ALL.map(|language| {
        words(language)
            .into_iter()
            .zip(0_u16..)
            .collect::<HashMap<_, _>>()
    });
    for (language, list) in Language::ALL.into_iter().zip(&lists) {
        for (&word, &expected) in list {
            let ids = lookup(word).unwrap();
            assert_eq!(index(&ids, language), Some(expected), "{word}");
            for (other, other_list) in Language::ALL.into_iter().zip(&lists) {
                assert_eq!(
                    index(&ids, other),
                    other_list.get(word).copied(),
                    "{word} in {}",
                    other.name()
                );
            }
        }
    }
    assert_eq!(lookup("not-a-word"), None);
}

#[test]
fn nfc_nfkd_and_upper_case_forms_normalize_to_the_list_word() {
    for language in Language::ALL {
        for word in words(language) {
            let nfc = compose(word);
            for form in [
                word.to_owned(),
                word.to_uppercase(),
                nfc.clone(),
                nfc.to_uppercase(),
            ] {
                assert_eq!(normalize(&form).as_deref(), Some(word), "{form}");
            }
        }
    }
}

#[test]
fn words_longer_than_any_list_word_are_not_looked_up() {
    let longest = Language::ALL
        .into_iter()
        .flat_map(words)
        .max_by_key(|word| word.len())
        .unwrap();
    assert_eq!(longest.len(), MAX_WORD_BYTES);
    assert_eq!(normalize(longest).as_deref(), Some(longest));
    assert!(normalize(&format!("{longest}a")).is_none());
    assert!(normalize(&"a".repeat(MAX_WORD_BYTES + 1)).is_none());
    assert_eq!(
        normalize(&"a".repeat(MAX_WORD_BYTES)),
        Some("a".repeat(MAX_WORD_BYTES))
    );

    // A precomposed letter that decomposes past the limit makes the word too long, as does a
    // syllable whose jamo do not fit.
    assert!(normalize(&format!("{}\u{E9}", "a".repeat(MAX_WORD_BYTES - 2))).is_none());
    assert!(normalize(&format!("{}\u{AC01}", "a".repeat(MAX_WORD_BYTES - 8))).is_none());
    assert!(normalize(&format!("{}\u{AC01}", "a".repeat(MAX_WORD_BYTES - 9))).is_some());

    let mut normalizer = Normalizer::new();
    "a".repeat(MAX_WORD_BYTES + 1)
        .chars()
        .for_each(|c| normalizer.push(c));
    assert_eq!(normalizer.lookup(), None);
    normalizer.clear();
    "abandon".chars().for_each(|c| normalizer.push(c));
    assert_eq!(
        normalizer
            .lookup()
            .and_then(|ids| index(&ids, Language::English)),
        Some(0)
    );
}

#[test]
fn hangul_syllables_decompose_by_the_unicode_algorithm() {
    assert_eq!(hangul('\u{ABFF}'), None);
    assert_eq!(hangul('\u{AC00}'), Some(('\u{1100}', '\u{1161}', None)));
    assert_eq!(
        hangul('\u{AC01}'),
        Some(('\u{1100}', '\u{1161}', Some('\u{11A8}')))
    );
    // 한 (HAN): lead 18, vowel 0, tail 4.
    assert_eq!(
        hangul('\u{D55C}'),
        Some(('\u{1112}', '\u{1161}', Some('\u{11AB}')))
    );
    assert_eq!(
        hangul('\u{D7A3}'),
        Some(('\u{1112}', '\u{1175}', Some('\u{11C2}')))
    );
    assert_eq!(hangul('\u{D7A4}'), None);
    assert_eq!(hangul('a'), None);
}

#[test]
fn only_the_letters_the_lists_need_are_decomposed() {
    assert_eq!(decomposition('\u{E9}'), Some(('e', ACUTE)));
    assert_eq!(decomposition('\u{3071}'), Some(('\u{306F}', SEMI_VOICED)));
    // Letters with a decomposition that no list word holds stay as they are.
    for c in ['a', '\u{E0}', '\u{E7}', '\u{FC}', '\u{3062}', '\u{30AC}'] {
        assert_eq!(decomposition(c), None, "{c}");
    }
    let mut normalizer = Normalizer::new();
    "\u{C7}A".chars().for_each(|c| normalizer.push(c));
    assert_eq!(normalizer.word.as_str(), "\u{E7}a");
}

#[test]
fn the_languages_are_named_after_their_files_in_bip_order() {
    let names = Language::ALL.map(Language::name);
    assert_eq!(
        names,
        [
            "english",
            "japanese",
            "korean",
            "spanish",
            "chinese_simplified",
            "chinese_traditional",
            "french",
            "italian",
            "czech",
            "portuguese"
        ]
    );
    for (position, language) in Language::ALL.into_iter().enumerate() {
        assert_eq!(language.position(), position);
    }
}

#[test]
fn a_language_set_holds_what_was_added() {
    assert!(Languages::EMPTY.is_empty());
    assert_eq!(Languages::default(), Languages::EMPTY);
    assert_eq!(Languages::EMPTY.iter().count(), 0);
    for language in Language::ALL {
        let one = Languages::EMPTY.with(language);
        assert!(!one.is_empty() && one.contains(language));
        assert_eq!(one.iter().collect::<Vec<_>>(), [language]);
        // Adding a language the set already holds leaves the set as it is.
        assert_eq!(one.with(language), one);
        assert_eq!([language, language].into_iter().collect::<Languages>(), one);
        for other in Language::ALL.into_iter().filter(|&other| other != language) {
            assert!(!one.contains(other));
        }
    }
    let all = Language::ALL.into_iter().collect::<Languages>();
    assert_eq!(all.iter().collect::<Vec<_>>(), Language::ALL);
    let chinese = [Language::ChineseTraditional, Language::ChineseSimplified]
        .into_iter()
        .collect::<Languages>();
    assert_eq!(
        format!("{chinese:?}"),
        "{ChineseSimplified, ChineseTraditional}"
    );
}

#[test]
fn an_index_is_absent_only_where_the_list_lacks_the_word() {
    let mut ids = [ABSENT; LANGUAGES];
    ids[Language::French.position()] = 0;
    ids[Language::Czech.position()] = 2047;
    assert_eq!(index(&ids, Language::French), Some(0));
    assert_eq!(index(&ids, Language::Czech), Some(2047));
    assert_eq!(index(&ids, Language::English), None);
}
