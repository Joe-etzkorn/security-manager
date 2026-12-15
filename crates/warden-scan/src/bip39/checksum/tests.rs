//! UT-DET-bip39, checksum part: the reference check agrees with every vector; every phrase of the
//! true-positive corpus is valid in exactly the lists the reference names; a changed checksum bit,
//! a length outside BIP-39, words in list order and repetitive words are never valid; and each
//! length leaves as many valid last words as its entropy bits allow.

use super::super::testing::{
    corpus, corpus_of, encode, generated, ids, position, reference_languages, vectors, word, words,
};
use super::super::wordlist::ABSENT;
use super::*;

#[test]
fn the_test_encoder_matches_every_vector() {
    for vector in vectors() {
        assert_eq!(
            encode(&vector.entropy, vector.language),
            vector.words(),
            "{}",
            vector.phrase
        );
    }
}

#[test]
fn the_reference_check_names_the_lists_of_every_vector() {
    assert_eq!(vectors().len(), 320);
    for vector in vectors() {
        assert_eq!(
            reference_languages(&vector.words()),
            vector.valid_in,
            "{}",
            vector.phrase
        );
        assert!(vector.valid_in.contains(vector.language));
    }
}

#[test]
fn every_phrase_of_the_corpus_is_valid_in_exactly_the_lists_the_reference_names() {
    // The 160 vectors that are not patterned, and three generated phrases per list and length.
    assert_eq!(corpus().len(), 160 + 10 * 5 * 3);
    for case in corpus() {
        let phrase = case.words.join(" ");
        assert_eq!(validate(&ids(&case.words)), case.valid_in, "{phrase}");
        assert!(case.valid_in.contains(case.language), "{phrase}");
    }
}

#[test]
fn the_patterned_vectors_pass_the_checksum_but_are_repetitive() {
    assert_eq!(
        vectors().iter().filter(|vector| vector.patterned()).count(),
        160
    );
    for vector in vectors() {
        let words = ids(&vector.words());
        assert_eq!(repetitive(&words), vector.patterned(), "{}", vector.phrase);
        if vector.patterned() {
            // Valid phrases that protect nothing: only the repetition keeps them out.
            let (entropy_bytes, checksum_bits) = shape(words.len()).unwrap();
            assert!(checksum_holds(
                &words,
                vector.language,
                entropy_bytes,
                checksum_bits
            ));
            assert!(!sorted(&words, vector.language));
            assert_eq!(validate(&words), Languages::EMPTY, "{}", vector.phrase);
        }
    }
}

#[test]
fn at_most_half_the_words_distinct_is_repetitive() {
    for count in [12, 15, 18, 21, 24] {
        for distinct in 1..=count {
            // The same number of distinct words, cycling and in runs.
            let cycling = (0..count).map(|at| at % distinct);
            let runs = (0..count).map(|at| at * distinct / count);
            for indices in [cycling.collect::<Vec<_>>(), runs.collect()] {
                let phrase = indices
                    .iter()
                    .map(|&index| word(Language::English, index))
                    .collect::<Vec<_>>();
                assert_eq!(
                    repetitive(&ids(&phrase)),
                    distinct * 2 <= count,
                    "{distinct} distinct of {count}: {indices:?}"
                );
            }
        }
    }
}

#[test]
fn one_word_filling_half_the_words_is_repetitive() {
    for count in [12_usize, 15, 18, 21, 24] {
        for most in 1..=count {
            // The same word `most` times and distinct words otherwise, so more than half of the
            // words stay distinct until `most` passes half: first the repeats, then last.
            let first = (0..count)
                .map(|at| at.saturating_sub(most - 1))
                .collect::<Vec<_>>();
            let last = first.iter().rev().copied().collect::<Vec<_>>();
            for indices in [first, last] {
                let phrase = indices
                    .iter()
                    .map(|&index| word(Language::English, index))
                    .collect::<Vec<_>>();
                assert_eq!(
                    repetitive(&ids(&phrase)),
                    most >= count.div_ceil(2),
                    "{most} repeats of {count}: {indices:?}"
                );
            }
        }
    }
    // A label before every word, as in `Word 1: … Word 2: …`, read as one block of 24 words.
    let labelled = corpus_of(Language::English, 12)[0]
        .words
        .iter()
        .flat_map(|&listed| ["word", listed])
        .collect::<Vec<_>>();
    assert!(repetitive(&ids(&labelled)));
    assert_eq!(validate(&ids(&labelled)), Languages::EMPTY);
}

#[test]
fn changing_the_last_bit_of_a_phrase_makes_it_invalid_everywhere() {
    let phrases = vectors()
        .iter()
        .map(|vector| (vector.language, vector.words()))
        .chain(
            generated()
                .iter()
                .map(|case| (case.language, case.words.clone())),
        );
    for (language, mut phrase) in phrases {
        let last = phrase.pop().unwrap();
        phrase.push(word(language, position(language, last) ^ 1));
        let words = ids(&phrase);
        let (entropy_bytes, checksum_bits) = shape(words.len()).unwrap();
        assert!(!checksum_holds(
            &words,
            language,
            entropy_bytes,
            checksum_bits
        ));
        assert_eq!(reference_languages(&phrase), Languages::EMPTY, "{phrase:?}");
        assert_eq!(validate(&words), Languages::EMPTY, "{phrase:?}");
    }
}

#[test]
fn each_length_leaves_as_many_valid_last_words_as_its_entropy_bits_allow() {
    for (count, valid) in [(12, 128), (15, 64), (18, 32), (21, 16), (24, 8)] {
        for language in Language::ALL {
            let mut phrase = corpus_of(language, count)[0].words.clone();
            phrase.pop();
            let prefix = ids(&phrase);
            let found = ids(&words(language))
                .into_iter()
                .filter(|&last| {
                    let mut candidate = prefix.clone();
                    candidate.push(last);
                    validate(&candidate).contains(language)
                })
                .count();
            assert_eq!(found, valid, "{count} words in {}", language.name());
        }
    }
}

#[test]
fn the_shape_is_the_table_of_the_specification() {
    for count in 0..=40 {
        let expected = (128..=256)
            .step_by(32)
            .find(|entropy| (entropy + entropy / 32) / 11 == count)
            .map(|entropy| (entropy / 8, u32::try_from(entropy / 32).unwrap()));
        assert_eq!(shape(count), expected, "{count}");
    }
}

#[test]
fn other_lengths_are_never_valid() {
    let all = ids(&corpus_of(Language::English, 24)[0].words);
    for count in [
        0, 1, 2, 11, 13, 14, 16, 17, 19, 20, 22, 23, 25, 26, 27, 36, 48,
    ] {
        let words = all.iter().copied().cycle().take(count).collect::<Vec<_>>();
        assert_eq!(validate(&words), Languages::EMPTY, "{count}");
    }
    // Each valid length taken from the phrase's own words is a different phrase, valid or not; the
    // whole phrase is valid.
    assert!(validate(&all).contains(Language::English));
}

#[test]
fn a_word_missing_from_a_list_fails_the_checksum_in_that_list() {
    let case = corpus_of(Language::English, 12)[0];
    let mut words = ids(&case.words);
    assert!(checksum_holds(&words, Language::English, 16, 4));
    words[5][Language::English as usize] = ABSENT;
    assert!(!checksum_holds(&words, Language::English, 16, 4));
    // The indices in the other lists are unchanged, and so is the phrase's validity in them.
    let others = case
        .valid_in
        .iter()
        .filter(|&language| language != Language::English)
        .collect::<Languages>();
    assert_eq!(validate(&words), others);
}

/// Every window of `count` consecutive words of `list` that passes the checksum in `language`.
fn windows_passing_the_checksum(
    list: &[&'static str],
    language: Language,
    count: usize,
) -> Vec<Vec<Ids>> {
    let (entropy_bytes, checksum_bits) = shape(count).unwrap();
    let all = ids(list);
    all.windows(count)
        .filter(|window| checksum_holds(window, language, entropy_bytes, checksum_bits))
        .map(<[Ids]>::to_vec)
        .collect()
}

#[test]
fn words_in_list_order_or_its_reverse_are_never_valid() {
    for language in Language::ALL {
        let list = words(language);
        let reversed = list.iter().rev().copied().collect::<Vec<_>>();
        for count in [12, 15, 18, 21, 24] {
            for order in [&list, &reversed] {
                let passing = windows_passing_the_checksum(order, language, count);
                assert!(!passing.is_empty(), "{count} words of {}", language.name());
                for window in passing {
                    assert!(sorted(&window, language));
                    assert!(!validate(&window).contains(language));
                }
            }
        }
    }
}

#[test]
fn only_a_strict_rise_or_fall_is_list_order() {
    let english = |indices: &[usize]| {
        ids(&indices
            .iter()
            .map(|&index| word(Language::English, index))
            .collect::<Vec<_>>())
    };
    assert!(sorted(&english(&[1, 2, 3, 2047]), Language::English));
    assert!(sorted(&english(&[2047, 3, 2, 1]), Language::English));
    assert!(!sorted(&english(&[1, 2, 2, 3]), Language::English));
    assert!(!sorted(&english(&[3, 2, 2, 1]), Language::English));
    assert!(!sorted(&english(&[1, 3, 2, 4]), Language::English));
    assert!(!sorted(&english(&[0, 0, 0, 3]), Language::English));
}
