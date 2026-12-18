//! UT-DET-electrum and PT-DET-electrum (`THREAT_MODEL.md` T14): the reference gives Electrum's
//! test vectors their types; every vector of 12 or 13 list words that Electrum takes for a seed is
//! found with its version, list and location, and no other vector is; every seed made at test
//! time is found in every layout, in NFC and in upper case, and next to up to two list words;
//! nothing is found in changed seeds, 13-word seeds with the two-factor prefix, words in list order
//! or repeating, the lists themselves, prose and this repository's documents; findings never hold
//! a word; and any text gives well-formed findings.

use proptest::prelude::*;

use super::testing::{
    Made, VERSIONS, is_cjk, is_combining, kind_of, made, make, normal_form, prefix_kind,
    reference_kind, vectors, version_of,
};
use super::*;
use crate::bip39::scan::is_word_char;
use crate::bip39::testing::{compose, ids, position, words};
use crate::testing::position_at;

/// A text being built, with the spans of the seed words put in it.
#[derive(Default)]
struct Text {
    text: String,
    spans: Vec<(usize, usize)>,
}

impl Text {
    /// Appends characters that are not seed words.
    fn raw(&mut self, piece: &str) -> &mut Self {
        self.text.push_str(piece);
        self
    }

    /// Appends a seed word.
    fn word(&mut self, word: &str) -> &mut Self {
        let start = self.text.len();
        self.text.push_str(word);
        self.spans.push((start, self.text.len()));
        self
    }

    /// Appends the words with `separator` between them.
    fn joined(&mut self, words: &[&str], separator: &str) -> &mut Self {
        for (at, word) in words.iter().enumerate() {
            if at > 0 {
                self.raw(separator);
            }
            self.word(word);
        }
        self
    }

    /// The location the detector must report: from the earliest seed word to the latest.
    fn location(&self) -> Location {
        let start = self.spans.iter().map(|span| span.0).min().unwrap();
        let end = self.spans.iter().map(|span| span.1).max().unwrap();
        location(&self.text, start, end)
    }
}

/// The location of `text[start..end]`.
fn location(text: &str, start: usize, end: usize) -> Location {
    let last = text[..end].chars().next_back().unwrap();
    Location {
        start,
        end,
        first: position_at(text, start),
        last: position_at(text, end - last.len_utf8()),
    }
}

/// A layout: a name and how it writes a seed.
type Layout = (&'static str, fn(&[&str]) -> Text);

/// Every layout the made seeds are written in. None puts another list word next to the seed's.
const LAYOUTS: &[Layout] = &[
    ("spaces", |w| {
        let mut text = Text::default();
        text.joined(w, " ");
        text
    }),
    ("ideographic spaces", |w| {
        let mut text = Text::default();
        text.joined(w, "\u{3000}");
        text
    }),
    ("commas and a trailing newline", |w| {
        let mut text = Text::default();
        text.joined(w, ", ").raw("\n");
        text
    }),
    ("after a label", |w| {
        let mut text = Text::default();
        text.raw("Electrum seed: ").joined(w, " ");
        text
    }),
    ("lines", |w| {
        let mut text = Text::default();
        text.joined(w, "\n");
        text
    }),
    ("crlf lines", |w| {
        let mut text = Text::default();
        text.joined(w, "\r\n").raw("\r\n");
        text
    }),
    ("four to a line", |w| {
        let mut text = Text::default();
        for (at, word) in w.iter().enumerate() {
            text.raw(match at {
                0 => "",
                _ if at % 4 == 0 => "\n",
                _ => " ",
            });
            text.word(word);
        }
        text
    }),
    ("numbered lines", |w| {
        let mut text = Text::default();
        for (number, word) in (1..).zip(w) {
            text.raw(&format!("{number}. ")).word(word).raw("\n");
        }
        text
    }),
    ("numbered on one line", |w| {
        let mut text = Text::default();
        for (number, word) in (1..).zip(w) {
            text.raw(&format!("{number}) ")).word(word).raw(" ");
        }
        text
    }),
    ("numbered grid columns", |w| {
        // Two columns, read down the left one first: row r holds words r + 1 and r + 1 + rows.
        let rows = w.len().div_ceil(2);
        let mut text = Text::default();
        for row in 0..rows {
            text.raw(&format!("{:>2}. ", row + 1)).word(w[row]);
            if let Some(word) = w.get(row + rows) {
                text.raw(&format!("    {:>2}. ", row + rows + 1)).word(word);
            }
            text.raw("\n");
        }
        text
    }),
];

/// The seed the detector must report for `made`, written as `text`.
fn expected(made: &Made, text: &Text) -> Seed {
    Seed {
        version: made.version,
        language: made.language,
        words: made.words.len(),
        location: text.location(),
    }
}

/// The list in [`LISTS`] that holds every word of `seed` once lower-cased, with those words.
fn list_words(seed: &str) -> Option<(Language, Vec<&'static str>)> {
    let lowered = seed
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>();
    LISTS.into_iter().find_map(|language| {
        let list = words(language);
        lowered
            .iter()
            .map(|word| list.iter().copied().find(|listed| listed == word))
            .collect::<Option<Vec<_>>>()
            .map(|words| (language, words))
    })
}

/// The location of `seed` without the whitespace around it.
fn trimmed(seed: &str) -> Location {
    let start = seed.len() - seed.trim_start().len();
    location(seed, start, seed.trim_end().len())
}

#[test]
fn the_reference_gives_every_vector_of_list_words_its_type() {
    // 24 of the vectors are list words once lower-cased, from 2 to 25 words long; the others hold
    // words of Electrum's old list or a misspelt word. The types are Electrum's own.
    let mut checked = 0;
    for vector in vectors() {
        if let Some((_, words)) = list_words(vector.seed) {
            assert_eq!(reference_kind(&words), vector.kind, "line {}", vector.line);
            checked += 1;
        }
    }
    assert_eq!(vectors().len(), 36);
    assert_eq!(checked, 24);
}

#[test]
fn every_vector_is_found_exactly_when_electrum_takes_it_for_a_seed_of_12_or_13_words() {
    let mut found = 0;
    for vector in vectors() {
        let expected = match (version_of(vector.kind), list_words(vector.seed)) {
            (Some(version), Some((language, _))) if matches!(vector.words, 12 | 13) => {
                vec![Seed {
                    version,
                    language,
                    words: vector.words,
                    location: trimmed(vector.seed),
                }]
            }
            _ => vec![],
        };
        found += expected.len();
        assert_eq!(
            find(vector.seed),
            expected,
            "line {} ({})",
            vector.line,
            vector.case
        );
    }
    // The ten SEED_TEST_CASES, in four lists, and eight English seeds of Test_seeds: standard
    // (13 words, and 12 in three cases), two-factor (12 words, twice) and segwit (twice).
    assert_eq!(found, 18);
}

#[test]
fn the_made_seeds_cover_every_list_length_and_version() {
    assert_eq!(made().len(), 28);
    for language in LISTS {
        for count in [12, 13] {
            for version in VERSIONS {
                let wanted = version != Version::TwoFactor || count == 12;
                let present = made().iter().any(|seed| {
                    seed.language == language
                        && seed.words.len() == count
                        && seed.version == version
                        && reference_kind(&seed.words) == kind_of(version)
                });
                assert_eq!(present, wanted, "{} {count} {version:?}", language.name());
            }
        }
    }
}

#[test]
fn every_made_seed_is_found_in_every_layout() {
    for seed in made() {
        for (name, layout) in LAYOUTS {
            let text = layout(&seed.words);
            assert_eq!(
                find(&text.text),
                [expected(seed, &text)],
                "{} {} {:?} in {name}",
                seed.language.name(),
                seed.words.len(),
                seed.version
            );
        }
    }
}

#[test]
fn every_made_seed_is_found_in_nfc_and_in_upper_case() {
    for seed in made() {
        let nfc = seed
            .words
            .iter()
            .map(|word| compose(word))
            .collect::<Vec<_>>();
        let upper = nfc
            .iter()
            .map(|word| word.to_uppercase())
            .collect::<Vec<_>>();
        for form in [&nfc, &upper] {
            let form = form.iter().map(String::as_str).collect::<Vec<_>>();
            let mut text = Text::default();
            text.joined(&form, " ");
            assert_eq!(find(&text.text), [expected(seed, &text)], "{}", text.text);
        }
    }
}

/// The first list words, from the start of `seed`'s list, that are not in the seed and that leave
/// no window of 12 or 13 words but the seed's with a version when `before` of them stand before
/// the seed and `after` of them after it.
fn spare_words(seed: &Made, before: usize, after: usize) -> Vec<&'static str> {
    let list = words(seed.language);
    let unused = list
        .iter()
        .copied()
        .filter(|word| !seed.words.contains(word))
        .collect::<Vec<_>>();
    unused
        .windows(before + after)
        .map(<[&str]>::to_vec)
        .find(|spare| {
            let all = [&spare[..before], &seed.words, &spare[before..]].concat();
            [12, 13].into_iter().all(|length| {
                all.windows(length).enumerate().all(|(start, window)| {
                    start == before && length == seed.words.len()
                        || reference_kind(window).is_empty()
                })
            })
        })
        .unwrap()
}

#[test]
fn up_to_two_list_words_next_to_a_seed_do_not_hide_it() {
    for seed in made() {
        for (before, after) in [(1, 0), (2, 0), (0, 1), (0, 2), (1, 1)] {
            let spare = spare_words(seed, before, after);
            let mut text = Text::default();
            text.raw(
                &spare[..before]
                    .iter()
                    .map(|word| format!("{word} "))
                    .collect::<String>(),
            )
            .joined(&seed.words, " ")
            .raw(
                &spare[before..]
                    .iter()
                    .map(|word| format!(" {word}"))
                    .collect::<String>(),
            );
            assert_eq!(
                find(&text.text),
                [expected(seed, &text)],
                "{} words, {before} before and {after} after",
                seed.words.len()
            );
        }
    }
}

#[test]
fn three_list_words_next_to_a_seed_of_12_hide_it() {
    // 15 list words in a row are checked in windows of 13 only (`THREAT_MODEL.md` G29).
    for seed in made().iter().filter(|seed| seed.words.len() == 12) {
        let spare = spare_words(seed, 3, 0);
        let text = [&spare[..], &seed.words].concat().join(" ");
        assert_eq!(find(&text), [], "{}", seed.language.name());
    }
}

#[test]
fn sixteen_list_words_in_a_row_are_not_checked() {
    // A seed of 13 with three list words next to it is no candidate at all.
    for seed in made().iter().filter(|seed| seed.words.len() == 13) {
        let spare = &words(seed.language)[..3];
        let text = [spare, &seed.words].concat().join(" ");
        assert_eq!(find(&text), [], "{}", seed.language.name());
    }
}

/// `seed`'s words with the word at `at` changed to the next list word, or the one after, and so
/// on, until no window of 12 or 13 of them carries a version: a 13-word sequence is checked in
/// windows of 12 too.
fn changed(seed: &Made, at: usize) -> Vec<&'static str> {
    let list = words(seed.language);
    let index = position(seed.language, seed.words[at]);
    (1..list.len())
        .map(|step| {
            let mut words = seed.words.clone();
            words[at] = list[(index + step) % list.len()];
            words
        })
        .find(|words| {
            [12, 13].into_iter().all(|length| {
                words
                    .windows(length)
                    .all(|window| reference_kind(window).is_empty())
            })
        })
        .unwrap()
}

#[test]
fn a_seed_with_a_changed_word_is_found_in_no_layout() {
    // Every layout but the grid reads the words in their order only. The block reading the grid
    // row by row, another order, may carry a version by chance, as any words may.
    for seed in made() {
        for at in [0, seed.words.len() / 2, seed.words.len() - 1] {
            let words = changed(seed, at);
            for (name, layout) in LAYOUTS {
                if *name != "numbered grid columns" {
                    assert_eq!(find(&layout(&words).text), [], "{name}");
                }
            }
        }
    }
}

/// The type the hash of `words` would give them if two-factor seeds had any number of words,
/// or none when one of their windows of 12 carries a version: the 13-word sequence is checked in
/// those windows too.
fn alone_with_its_prefix(words: &[&str]) -> &'static str {
    if words
        .windows(12)
        .any(|window| !reference_kind(window).is_empty())
    {
        ""
    } else {
        prefix_kind(words)
    }
}

#[test]
fn a_13_word_seed_with_the_two_factor_prefix_is_not_found() {
    // Electrum takes a two-factor seed only with 12 words, or 20 and more.
    for language in LISTS {
        let label = format!("electrum 13 words two-factor prefix {}", language.name());
        let words = make(&label, language, 13, "2fa", alone_with_its_prefix);
        assert_eq!(reference_kind(&words), "");
        assert_eq!(version(&ids(&words), language), None, "{}", language.name());
        assert_eq!(find(&words.join(" ")), [], "{}", language.name());
    }
}

/// The words of `language` at the indices `shape` gives for two numbers, both raised from 0 until
/// the words carry a version.
fn with_a_version(
    language: Language,
    shape: impl Fn(usize, usize) -> Vec<usize>,
) -> Vec<&'static str> {
    let list = words(language);
    (0..2048)
        .flat_map(|first| (0..2048).map(move |second| (first, second)))
        .map(|(first, second)| {
            shape(first, second)
                .into_iter()
                .map(|index| list[index])
                .collect::<Vec<_>>()
        })
        .find(|words| !reference_kind(words).is_empty())
        .unwrap()
}

/// Ten indices 150 apart, then two more above them, all rising.
fn rising(first: usize, second: usize) -> Vec<usize> {
    let mut indices = (0..10).map(|step| 150 * step).collect::<Vec<_>>();
    indices.extend([1400 + first % 300, 1700 + second % 300]);
    indices
}

#[test]
fn words_in_list_order_are_not_reported_even_with_a_version() {
    for language in LISTS {
        let up = with_a_version(language, rising);
        let down = with_a_version(language, |first, second| {
            rising(first, second).into_iter().rev().collect()
        });
        for words in [up, down] {
            assert!(version(&ids(&words), language).is_some());
            assert_eq!(SeedVersion.check(&ids(&words)), None);
            assert_eq!(find(&words.join(" ")), [], "{}", language.name());
        }
    }
}

#[test]
fn repeating_words_are_not_reported_even_with_a_version() {
    for language in LISTS {
        // Six distinct words twice over, and one word in every other place.
        let six_twice = with_a_version(language, |first, second| {
            let six = [11, 222, 333, 444, 1000 + first % 500, 1500 + second % 500];
            [six, six].concat()
        });
        let every_other = with_a_version(language, |first, second| {
            let others = [1, 2, 3, 4, 1000 + first % 500, 1500 + second % 500];
            others.into_iter().flat_map(|other| [7, other]).collect()
        });
        for words in [six_twice, every_other] {
            assert!(version(&ids(&words), language).is_some());
            assert_eq!(SeedVersion.check(&ids(&words)), None);
            assert_eq!(find(&words.join(" ")), [], "{}", language.name());
        }
    }
}

/// Every way the false-positive corpus lays out a whole list: groups of 12 to 15 words on a line,
/// one word per line, and numbered, each group apart from the next by a blank line.
fn list_layouts(list: &[&str]) -> Vec<String> {
    let mut layouts = Vec::new();
    for per_group in [12, 13, 14, 15] {
        let groups = list.chunks(per_group);
        layouts.push(
            groups
                .clone()
                .map(|group| group.join(" "))
                .collect::<Vec<_>>()
                .join("\n\n"),
        );
        layouts.push(
            groups
                .clone()
                .map(|group| group.join("\n"))
                .collect::<Vec<_>>()
                .join("\n\n"),
        );
        layouts.push(
            groups
                .map(|group| {
                    (1..)
                        .zip(group)
                        .map(|(number, word)| format!("{number}. {word}\n"))
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    layouts
}

#[test]
fn no_list_is_a_seed_in_any_layout() {
    // Without the list-order check, some of these groups would carry a version by chance.
    for language in LISTS {
        let list = words(language);
        let reversed = list.iter().rev().copied().collect::<Vec<_>>();
        for order in [&list, &reversed] {
            for text in list_layouts(order) {
                assert_eq!(find(&text), [], "{}", language.name());
            }
        }
    }
}

#[test]
fn the_four_lists_share_no_word_and_their_marks_are_what_electrum_drops() {
    // A seed's words are in one list only, and the normal form drops exactly the marks.
    for (at, &one) in LISTS.iter().enumerate() {
        for &other in &LISTS[at + 1..] {
            let other = words(other);
            assert!(words(one).iter().all(|word| !other.contains(word)));
        }
    }
    for language in LISTS {
        let cjk = matches!(language, Language::Japanese | Language::ChineseSimplified);
        for word in words(language) {
            for c in word.chars() {
                assert_ne!(c.is_alphabetic(), is_mark(c), "{word}");
                assert_eq!(is_mark(c), is_combining(c), "{word}");
                // Electrum drops the marks before it looks for CJK characters.
                if !is_mark(c) {
                    assert_eq!(is_cjk(c), cjk, "{word}");
                }
            }
        }
    }
}

#[test]
fn the_normal_form_joins_latin_words_with_a_space_and_cjk_words_with_nothing() {
    let spanish = [words(Language::Spanish)[0], words(Language::Spanish)[1]];
    assert_eq!(
        normal_form(&spanish),
        spanish
            .map(|word| word
                .chars()
                .filter(|&c| !is_combining(c))
                .collect::<String>())
            .join(" ")
    );
    let japanese = [words(Language::Japanese)[0], words(Language::Japanese)[1]];
    assert!(!normal_form(&japanese).contains(' '));
}

#[test]
fn the_version_is_read_from_the_first_byte_or_the_first_twelve_bits() {
    for words in [12, 13] {
        assert_eq!(read(&[0x01, 0xFF], words), Some(Version::Standard));
        assert_eq!(read(&[0x01], words), Some(Version::Standard));
        assert_eq!(read(&[0x10, 0x00], words), Some(Version::Segwit));
        assert_eq!(read(&[0x10, 0x0F], words), Some(Version::Segwit));
        assert_eq!(read(&[0x10, 0x2A], words), Some(Version::TwoFactorSegwit));
        for hash in [
            &[0x10, 0x30][..],
            &[0x10, 0xF0],
            &[0x10],
            &[0x00, 0x10],
            &[0x02],
            &[0x11, 0x00],
            &[0xF1],
            &[],
        ] {
            assert_eq!(read(hash, words), None, "{hash:?}");
        }
    }
    assert_eq!(read(&[0x10, 0x10], 12), Some(Version::TwoFactor));
    assert_eq!(read(&[0x10, 0x1F], 12), Some(Version::TwoFactor));
    assert_eq!(read(&[0x10, 0x10], 13), None);
}

#[test]
fn the_lengths_tried_leave_up_to_two_list_words_to_spare() {
    for words in 0..40 {
        let expected: &[usize] = match words {
            12 => &[12],
            13 | 14 => &[13, 12],
            15 => &[13],
            _ => &[],
        };
        assert_eq!(SeedVersion.lengths(words), expected, "{words}");
    }
}

#[test]
fn the_version_needs_every_word_in_the_list() {
    let seed = &made()[0];
    let mut mixed = seed.words.clone();
    mixed[5] = words(Language::Spanish)[100];
    assert_eq!(version(&ids(&mixed), seed.language), None);
    assert_eq!(SeedVersion.check(&ids(&mixed)), None);
    assert_eq!(
        SeedVersion.check(&ids(&seed.words)),
        Some((seed.version, seed.language))
    );
}

/// Prose and configuration that hold list words but no seed.
const PROSE: &str = "\
Write the twelve words of your Electrum seed on paper, in order, and keep the sheet somewhere \
safe. Never type them into a website, a chat or a support form: anyone who has the words can move \
the funds, from any device, at any time. A hardware wallet keeps the private key away from the \
computer, so malware on the computer cannot copy it.

[wallet]
network = \"mainnet\"
gap_limit = 20
use_change = true

Shopping list: milk, bread, apple, orange, butter, coffee, sugar, salt, pepper, rice, beans, \
tomato, potato, onion, garlic, lemon, honey, cheese.
";

#[test]
fn prose_and_the_repository_documents_hold_no_seed() {
    for (name, text) in [
        ("prose", PROSE),
        (
            "THREAT_MODEL.md",
            include_str!("../../../../THREAT_MODEL.md"),
        ),
        ("CLAUDE.md", include_str!("../../../../CLAUDE.md")),
    ] {
        assert_eq!(find(text), [], "{name}");
    }
}

#[test]
fn a_bip39_phrase_carries_a_version_by_chance_as_any_words_do() {
    // The BIP-39 vectors hold 32 phrases of 12 words and 16 of 15 in the four lists, whose
    // windows of 12 or 13 words carry a version by chance about one time in 216 or 228: one Spanish
    // phrase does. Both detectors report it, so a report merges findings of the same words.
    let text = include_str!("../../testdata/bip39/vectors.tsv");
    let found = find(text);
    assert_eq!(found.len(), 1);
    let seed = found[0];
    assert_eq!(
        (seed.version, seed.language, seed.words),
        (Version::Standard, Language::Spanish, 12)
    );
    let phrases = crate::bip39::find(text);
    assert!(
        phrases
            .iter()
            .any(|phrase| phrase.location == seed.location)
    );
}

#[test]
fn a_finding_holds_no_word_of_the_seed() {
    // `Seed` holds numbers, positions, a version and a list name only. Its debug form, with those
    // names taken out, has no letter left, so no word of any seed can be in it.
    let names = [
        "TwoFactorSegwit",
        "TwoFactor",
        "Standard",
        "Segwit",
        "Seed",
        "version",
        "language",
        "English",
        "Spanish",
        "Japanese",
        "ChineseSimplified",
        "words",
        "location",
        "Location",
        "start",
        "end",
        "first",
        "last",
        "Position",
        "line",
        "column",
    ];
    for seed in made() {
        let found = find(&seed.words.join(" "));
        assert_eq!(found.len(), 1);
        let mut debug = format!("{found:?}");
        for name in names {
            debug = debug.replace(name, "");
        }
        assert!(!debug.chars().any(char::is_alphabetic), "{debug}");
    }
}

#[test]
fn an_empty_text_or_one_without_list_words_has_no_seed() {
    for text in ["", "\n", "\r\n\r\n", "1. 2. 3.", "\u{FEFF}", "xyzzy plugh"] {
        assert_eq!(find(text), [], "{text:?}");
    }
}

/// Checks what every finding in any text must satisfy.
fn assert_well_formed(text: &str, found: &[Seed]) {
    let mut previous_end = 0;
    for seed in found {
        let Location {
            start,
            end,
            first,
            last,
        } = seed.location;
        assert!(previous_end <= start && start < end && end <= text.len());
        previous_end = end;
        assert!([12, 13].contains(&seed.words));
        assert!(seed.version != Version::TwoFactor || seed.words == 12);
        assert!(LISTS.contains(&seed.language));
        let covered = &text[start..end];
        assert!(covered.starts_with(is_word_char));
        assert!(covered.ends_with(is_word_char));
        assert_eq!(first, position_at(text, start));
        let last_char = covered.chars().next_back().unwrap();
        assert_eq!(last, position_at(text, end - last_char.len_utf8()));
    }
}

/// Pieces that make texts with list words, numbers and every kind of gap.
fn piece() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => (0..2048_usize, 0..4_usize)
            .prop_map(|(index, language)| words(LISTS[language])[index].to_owned()),
        1 => "[a-z]{1,8}",
        1 => (0..20_u32).prop_map(|number| format!("{number}.")),
        4 => prop::sample::select(vec![
            " ", "  ", "\t", "\n", "\r\n", "\n\n", ", ", ": ", ". ", "/", "|", "-", "\u{3000}",
        ])
        .prop_map(str::to_owned),
    ]
}

proptest! {
    #[test]
    fn any_text_gives_well_formed_findings(text in "\\PC*") {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn texts_of_list_words_and_gaps_give_well_formed_findings(
        pieces in prop::collection::vec(piece(), 0..80),
    ) {
        let text = pieces.concat();
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn a_seed_in_noise_is_found_once_where_it_is(
        seed in 0..28_usize,
        layout in 0..LAYOUTS.len(),
        before in "[ \t\r\n0-9.,:;/!?%#*-]{0,12}",
        after in "[ \t\r\n0-9.,:;/!?%#*-]{0,12}",
    ) {
        let seed = &made()[seed];
        let mut text = Text::default();
        text.raw(&before);
        let written = LAYOUTS[layout].1(&seed.words);
        let offset = text.text.len();
        text.text.push_str(&written.text);
        text.spans.extend(written.spans.iter().map(|&(start, end)| (start + offset, end + offset)));
        text.raw(&after);
        prop_assert_eq!(find(&text.text), vec![expected(seed, &text)]);
    }
}
