//! UT-DET-bip39 and PT-DET-bip39 (`THREAT_MODEL.md` T14): every phrase of the true-positive corpus
//! is found in every layout a person writes a phrase in, with its exact location and lists;
//! nothing is found in the false-positive corpus (changed checksums, the repetitive public test
//! phrases, the wordlists themselves, prose, code and this repository's documents, broken
//! layouts); findings never hold a word; and any text gives well-formed findings.

use proptest::prelude::*;

use super::testing::{
    Case, compose, corpus, corpus_of, encode, ids, position, vectors, word, words,
};
use super::*;
use crate::Position;

/// A text being built, with the spans of the phrase words put in it.
#[derive(Default)]
struct Text {
    text: String,
    spans: Vec<(usize, usize)>,
}

impl Text {
    /// Appends characters that are not phrase words.
    fn raw(&mut self, piece: &str) -> &mut Self {
        self.text.push_str(piece);
        self
    }

    /// Appends a phrase word.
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

    /// The location the detector must report: from the earliest phrase word to the latest.
    fn location(&self) -> Location {
        let start = self.spans.iter().map(|span| span.0).min().unwrap();
        let end = self.spans.iter().map(|span| span.1).max().unwrap();
        let last = self.text[..end].chars().next_back().unwrap();
        Location {
            start,
            end,
            first: position_at(&self.text, start),
            last: position_at(&self.text, end - last.len_utf8()),
        }
    }
}

/// Line and column of the character at byte `offset`, counted apart from the detector.
fn position_at(text: &str, offset: usize) -> Position {
    let mut position = Position { line: 1, column: 1 };
    let mut after_cr = false;
    for c in text[..offset].chars() {
        match c {
            '\n' if after_cr => after_cr = false,
            '\n' | '\r' => {
                position = Position {
                    line: position.line + 1,
                    column: 1,
                };
                after_cr = c == '\r';
            }
            _ => {
                position.column += 1;
                after_cr = false;
            }
        }
    }
    position
}

/// A layout: a name and how it writes a phrase.
type Layout = (&'static str, fn(&[&str]) -> Text);

/// One word per line, each line written by `line` from the word's number and the word.
fn per_line(words: &[&str], line: impl Fn(&mut Text, usize, &str)) -> Text {
    let mut text = Text::default();
    for (number, word) in (1..).zip(words) {
        line(&mut text, number, word);
    }
    text
}

/// Every layout of the true-positive corpus. Only two put other list words next to the phrase's:
/// the markdown table its header `Word` once, which a window skips, and the labelled numbers
/// `Word` before every word, which makes the block that reads them repetitive.
const LAYOUTS: &[Layout] = &[
    ("spaces", |w| {
        let mut text = Text::default();
        text.joined(w, " ");
        text
    }),
    ("tabs and trailing newline", |w| {
        let mut text = Text::default();
        text.joined(w, "\t").raw("\n");
        text
    }),
    ("commas", |w| {
        let mut text = Text::default();
        text.joined(w, ", ");
        text
    }),
    ("csv", |w| {
        let mut text = Text::default();
        text.joined(w, ",");
        text
    }),
    ("pipes", |w| {
        let mut text = Text::default();
        text.raw("| ").joined(w, " | ").raw(" |");
        text
    }),
    ("ideographic spaces", |w| {
        let mut text = Text::default();
        text.joined(w, "\u{3000}");
        text
    }),
    ("cjk commas", |w| {
        let mut text = Text::default();
        text.joined(w, "\u{FF0C}");
        text
    }),
    ("ideographic commas", |w| {
        let mut text = Text::default();
        text.joined(w, "\u{3001}");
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
    ("cr lines", |w| {
        let mut text = Text::default();
        text.joined(w, "\r");
        text
    }),
    ("rules between lines", |w| {
        let mut text = Text::default();
        text.joined(w, "\n-----\n").raw("\n");
        text
    }),
    ("numbered lines", |w| {
        per_line(w, |text, number, word| {
            text.raw(&format!("{number}. ")).word(word).raw("\n");
        })
    }),
    ("zero-padded numbers", |w| {
        per_line(w, |text, number, word| {
            text.raw(&format!("{number:02}) ")).word(word).raw("\n");
        })
    }),
    ("hash numbers", |w| {
        per_line(w, |text, number, word| {
            text.raw(&format!("#{number} ")).word(word).raw("\n");
        })
    }),
    ("labelled numbers", |w| {
        per_line(w, |text, number, word| {
            text.raw(&format!("Word {number}: ")).word(word).raw("\n");
        })
    }),
    ("arrows before numbers", |w| {
        // Only the numbered layout reads this: the arrow is a hard character, so the lines do not
        // join as a block or a column.
        per_line(w, |text, number, word| {
            text.raw(&format!("\u{2192} {number}. "))
                .word(word)
                .raw("\n");
        })
    }),
    ("bullets", |w| {
        per_line(w, |text, _, word| {
            text.raw("- ").word(word).raw("\n");
        })
    }),
    ("stars", |w| {
        per_line(w, |text, _, word| {
            text.raw("  * ").word(word).raw("\n");
        })
    }),
    ("round bullets", |w| {
        per_line(w, |text, _, word| {
            text.raw("\u{2022} ").word(word).raw("\n");
        })
    }),
    ("markdown table", |w| {
        let mut text = Text::default();
        text.raw("| # | Word |\n|---|------|\n");
        for (number, word) in (1..).zip(w) {
            text.raw(&format!("| {number} | ")).word(word).raw(" |\n");
        }
        text
    }),
    ("ascii table", |w| {
        let mut text = Text::default();
        text.raw("+----+----------+\n");
        for (number, word) in (1..).zip(w) {
            text.raw(&format!("| {number:<2} | "))
                .word(word)
                .raw(" |\n+----+----------+\n");
        }
        text
    }),
    ("numbered csv", |w| {
        per_line(w, |text, number, word| {
            text.raw(&format!("{number},")).word(word).raw("\r\n");
        })
    }),
    ("json array", |w| {
        let mut text = Text::default();
        text.raw("[\"").joined(w, "\", \"").raw("\"]");
        text
    }),
    ("pretty json array", |w| {
        let mut text = Text::default();
        text.raw("{\n  \"words\": [\n    \"")
            .joined(w, "\",\n    \"")
            .raw("\"\n  ]\n}\n");
        text
    }),
    ("json string", |w| {
        let mut text = Text::default();
        text.raw("{\"mnemonic\": \"").joined(w, " ").raw("\"}");
        text
    }),
    ("python list", |w| {
        let mut text = Text::default();
        text.raw("words = ['").joined(w, "', '").raw("']\n");
        text
    }),
    ("env file", |w| {
        let mut text = Text::default();
        text.raw("API_URL=https://example.invalid\nSEED_PHRASE=")
            .joined(w, " ")
            .raw("\nDEBUG=1\n");
        text
    }),
    ("quoted env value", |w| {
        let mut text = Text::default();
        text.raw("export MNEMONIC=\"").joined(w, " ").raw("\"\n");
        text
    }),
    ("yaml", |w| {
        let mut text = Text::default();
        text.raw("wallet:\n  mnemonic: ")
            .joined(w, " ")
            .raw("\n  derivation_path: \"m/44'/0'/0'\"\n");
        text
    }),
    ("label on the line", |w| {
        let mut text = Text::default();
        text.raw("Seed phrase: ").joined(w, " ").raw(".");
        text
    }),
    ("heading and blank lines", |w| {
        let mut text = Text::default();
        text.raw("# Backup\n\nMy recovery phrase\n\n")
            .joined(w, " ")
            .raw("\n\nNever share it!\n");
        text
    }),
    ("grid rows", |w| {
        let mut text = Text::default();
        for (row, chunk) in w.chunks(3).enumerate() {
            if row > 0 {
                text.raw("\n");
            }
            text.joined(chunk, "   ");
        }
        text
    }),
    ("numbered grid rows", |w| {
        let mut text = Text::default();
        for (row, chunk) in w.chunks(4).enumerate() {
            for (column, word) in chunk.iter().enumerate() {
                text.raw(&format!("{:>2}. ", row * 4 + column + 1))
                    .word(word)
                    .raw("  ");
            }
            text.raw("\n");
        }
        text
    }),
    ("numbered grid columns", |w| {
        let rows = w.len().div_ceil(2);
        let mut text = Text::default();
        for row in 0..rows {
            text.raw(&format!("{:>2}. ", row + 1)).word(w[row]);
            if let Some(right) = w.get(row + rows) {
                text.raw(&format!("    {:>2}. ", row + rows + 1))
                    .word(right);
            }
            text.raw("\n");
        }
        text
    }),
    ("numbered groups with blank lines", |w| {
        per_line(w, |text, number, word| {
            if number > 1 && number % 3 == 1 {
                text.raw("\n");
            }
            text.raw(&format!("{number}. ")).word(word).raw("\n");
        })
    }),
    ("reversed numbered lines", |w| {
        let mut text = Text::default();
        for (index, word) in w.iter().enumerate().rev() {
            text.raw(&format!("{}. ", index + 1)).word(word).raw("\n");
        }
        text
    }),
    ("wrapped after a label", |w| {
        let half = w.len() / 2;
        let mut text = Text::default();
        text.raw("Recovery phrase: ")
            .joined(&w[..half], " ")
            .raw("\n")
            .joined(&w[half..], " ")
            .raw("\n");
        text
    }),
    ("quoted and indented", |w| {
        let mut text = Text::default();
        text.raw("    \"").joined(w, " ").raw("\"\n");
        text
    }),
    ("markdown quote", |w| {
        let mut text = Text::default();
        text.raw("> ").joined(w, " ").raw("\n");
        text
    }),
    ("after text with wide characters", |w| {
        let mut text = Text::default();
        text.raw("Notizen \u{2013} \u{FC}berpr\u{FC}ft \u{65E5}\u{672C}\n\n  Meine W\u{F6}rter: ")
            .joined(w, " ")
            .raw(" \u{2713}\n");
        text
    }),
    ("byte order mark", |w| {
        let mut text = Text::default();
        text.raw("\u{FEFF}").joined(w, " ").raw("\r\n");
        text
    }),
];

/// Whether the layout named `name` writes a phrase of `count` words as two lines of 12, each a
/// candidate of its own besides the phrase.
fn in_two_phrase_lines(name: &str, count: usize) -> bool {
    name == "wrapped after a label" && count == 24
}

/// Whether the layout named `name` holds, besides a phrase of `count` words, another candidate
/// that passes the checksum by chance: a column or block that takes in the table header `Word`,
/// one that reads the words row by row or from the bottom up instead of in the order of their
/// numbers, or a line of a 24-word phrase wrapped over two lines.
fn has_another_candidate(name: &str, count: usize) -> bool {
    matches!(
        name,
        "markdown table" | "numbered grid columns" | "reversed numbered lines"
    ) || in_two_phrase_lines(name, count)
}

/// The layout named `name`.
fn layout(name: &str) -> fn(&[&str]) -> Text {
    LAYOUTS
        .iter()
        .find(|(listed, _)| *listed == name)
        .unwrap_or_else(|| panic!("no layout {name}"))
        .1
}

/// Asserts that `text` holds exactly the phrase `case` where the text says.
fn assert_found(case: &Case, layout: &str, text: &Text) {
    let expected = Phrase {
        languages: case.valid_in,
        words: case.words.len(),
        location: text.location(),
    };
    assert_eq!(
        find(&text.text),
        [expected],
        "{layout}: {} in {:?}",
        case.words.join(" "),
        text.text
    );
}

#[test]
fn every_vector_but_the_patterned_ones_is_found_as_the_reference_writes_it() {
    for vector in vectors() {
        let found = find(vector.phrase);
        if vector.patterned() {
            assert_eq!(found, [], "{}", vector.phrase);
            continue;
        }
        let expected = Phrase {
            languages: vector.valid_in,
            words: vector.words().len(),
            location: Location {
                start: 0,
                end: vector.phrase.len(),
                first: Position { line: 1, column: 1 },
                last: Position {
                    line: 1,
                    column: vector.phrase.chars().count(),
                },
            },
        };
        assert_eq!(found, [expected], "{}", vector.phrase);
    }
}

#[test]
fn every_phrase_is_found_in_every_layout() {
    for case in corpus() {
        for (name, layout) in LAYOUTS {
            assert_found(case, name, &layout(&case.words));
        }
    }
}

#[test]
fn the_patterned_vectors_are_found_in_no_layout() {
    for vector in vectors().iter().filter(|vector| vector.patterned()) {
        let words = vector.words();
        for (name, layout) in LAYOUTS {
            // The other candidates of a patterned vector repeat its words as much as it does, but
            // a line of a wrapped one holds fewer repeats.
            if in_two_phrase_lines(name, words.len()) {
                continue;
            }
            let text = layout(&words);
            assert_eq!(find(&text.text), [], "{name}: {:?}", text.text);
        }
    }
}

#[test]
fn every_phrase_is_found_in_nfc_and_in_upper_case() {
    for case in corpus() {
        let nfc = case.words.iter().copied().map(compose).collect::<Vec<_>>();
        let nfc = nfc.iter().map(String::as_str).collect::<Vec<_>>();
        let upper = nfc
            .iter()
            .map(|word| word.to_uppercase())
            .collect::<Vec<_>>();
        let upper = upper.iter().map(String::as_str).collect::<Vec<_>>();
        let title = nfc
            .iter()
            .map(|word| {
                let mut chars = word.chars();
                chars.next().map_or_else(String::new, |first| {
                    first.to_uppercase().chain(chars).collect()
                })
            })
            .collect::<Vec<_>>();
        let title = title.iter().map(String::as_str).collect::<Vec<_>>();
        for (form, words) in [
            ("nfc", &nfc),
            ("upper case", &upper),
            ("title case", &title),
        ] {
            for name in ["spaces", "lines", "numbered lines"] {
                assert_found(case, &format!("{form}, {name}"), &layout(name)(words));
            }
        }
    }
}

/// Two phrases of `count` words in `language` that together are no phrase of 24 words (two
/// 12-word phrases on following lines are also read as one block of 24, which passes the checksum
/// by chance one time in 256; a longer block is never checked).
fn two_phrases(language: Language, count: usize) -> (&'static Case, &'static Case) {
    let all = corpus_of(language, count);
    all.iter()
        .flat_map(|&one| all.iter().map(move |&two| (one, two)))
        .find(|(one, two)| {
            let both = [one.words.as_slice(), two.words.as_slice()].concat();
            !core::ptr::eq(*one, *two) && checksum::validate(&ids(&both)).is_empty()
        })
        .unwrap()
}

#[test]
fn phrases_on_following_lines_are_found_one_by_one() {
    for language in Language::ALL {
        for count in [12, 15, 18, 21, 24] {
            let (one, two) = two_phrases(language, count);
            let (first, second) = (one.words.join(" "), two.words.join(" "));
            for separator in ["\n", "\n\n", "\r\n-----\r\n"] {
                let text = format!("{first}{separator}{second}");
                let found = find(&text);
                assert_eq!(found.len(), 2, "{text:?}");
                assert_eq!(found[0].location.start, 0);
                assert_eq!(found[0].location.end, first.len());
                assert_eq!(found[1].location.start, text.len() - second.len());
                assert_eq!(found[1].location.end, text.len());
                assert_eq!(found[0].languages, one.valid_in);
                assert_eq!(found[1].languages, two.valid_in);
            }
        }
    }
}

#[test]
fn columns_split_by_a_blank_line_are_found_one_by_one() {
    let (one, two) = two_phrases(Language::English, 12);
    let text = format!("{}\n\n{}\n", one.words.join("\n"), two.words.join("\n"));
    let found = find(&text);
    assert_eq!(found.len(), 2, "{text:?}");
    assert_eq!(found[0].location.first.line, 1);
    assert_eq!(found[0].location.last.line, 12);
    assert_eq!(found[1].location.first.line, 14);
    assert_eq!(found[1].location.last.line, 25);
}

#[test]
fn a_24_word_phrase_on_two_lines_is_one_phrase() {
    for case in corpus().iter().filter(|case| case.words.len() == 24) {
        let mut text = Text::default();
        text.joined(&case.words[..12], " ")
            .raw("\n")
            .joined(&case.words[12..], " ");
        assert_found(case, "two lines", &text);
    }
}

#[test]
fn two_list_words_next_to_a_phrase_do_not_hide_it() {
    // Before the phrase, on its line and on the line above it.
    for case in corpus() {
        let words = &case.words;
        let other = if case.language == Language::English {
            Language::French
        } else {
            Language::English
        };
        let extra = [word(other, 1), word(other, 2)];
        // A list word of another list: the window that ends with the phrase comes first.
        let mut text = Text::default();
        text.raw(extra[0])
            .raw(" ")
            .raw(extra[1])
            .raw(" ")
            .joined(words, " ");
        assert_found(case, "two words before", &text);
        let mut text = Text::default();
        text.raw(extra[0])
            .raw("\n")
            .raw(extra[1])
            .raw("\n")
            .joined(words, "\n");
        assert_found(case, "two lines before", &text);
    }
}

#[test]
fn a_column_next_to_a_line_of_words_is_still_found() {
    // The block takes in the three words of the last line, and its 15 words are no phrase; the
    // column stops before them.
    for case in corpus_of(Language::English, 12) {
        let line = words(Language::English)
            .chunks(3)
            .find(|three| {
                checksum::validate(&ids(&[case.words.as_slice(), three].concat())).is_empty()
            })
            .unwrap()
            .join(" ");
        let mut text = Text::default();
        text.joined(&case.words, "\n")
            .raw("\n")
            .raw(&line)
            .raw("\n");
        assert_found(case, "column then line", &text);
    }
}

/// The words of `case` with the last word's index changed in its lowest bit: the checksum fails
/// in every list (`changing_the_last_bit_of_a_phrase_makes_it_invalid_everywhere`).
fn broken(case: &Case) -> Vec<&'static str> {
    let mut words = case.words.clone();
    let last = words.pop().unwrap();
    words.push(word(case.language, position(case.language, last) ^ 1));
    words
}

#[test]
fn a_phrase_with_a_wrong_checksum_is_found_in_no_layout() {
    for case in corpus() {
        let words = broken(case);
        for (name, layout) in LAYOUTS {
            if has_another_candidate(name, words.len()) {
                continue;
            }
            let text = layout(&words);
            assert_eq!(find(&text.text), [], "{name}: {:?}", text.text);
        }
    }
}

#[test]
fn hard_or_missing_separators_break_a_phrase() {
    for case in corpus() {
        let words = &case.words;
        for separator in [
            "/", "_", ".", ":", "-", "+", "\u{B7}", "'", " . ", ": ", " = ", "!", "?", "@", "\\",
            "\u{3002}", "\u{FF1A}",
        ] {
            let text = words.join(separator);
            assert_eq!(find(&text), [], "{separator:?}: {text}");
        }
        // Rows of three words with a hard character at every line break, after the last word of
        // a row or before the first word of the next.
        for (suffix, prefix) in [(" /", ""), ("!", ""), ("", "/ "), ("", "\u{2192} ")] {
            let text = words
                .chunks(3)
                .map(|row| row.join(" "))
                .collect::<Vec<_>>()
                .join(&format!("{suffix}\n{prefix}"));
            assert_eq!(find(&text), [], "{suffix:?} and {prefix:?}: {text}");
        }
    }
}

#[test]
fn more_numbered_words_after_a_phrase_do_not_hide_it() {
    // The words numbered without a gap are cut to the longest phrase length they reach, and a
    // number above 24 is no slot. The arrows keep every layout but the numbered one out.
    let arrows = layout("arrows before numbers");
    for case in corpus() {
        for extra in 1..=2 {
            let mut text = arrows(&case.words);
            for (number, word) in (case.words.len() + 1..).zip(&case.words[..extra]) {
                text.raw(&format!("\u{2192} {number}. {word}\n"));
            }
            assert_found(case, &format!("{extra} more numbered words"), &text);
        }
    }
}

#[test]
fn a_phrase_short_of_a_word_or_split_in_two_is_not_found() {
    for case in corpus() {
        let words = &case.words;
        let count = words.len();
        if count == 12 {
            // Eleven words are too few for any phrase.
            let short = &words[..11];
            assert_eq!(find(&short.join(" ")), []);
            assert_eq!(find(&short.join("\n")), []);
        }
        // Split into parts of fewer than 12 words: by a word in no list, by a blank line or a line
        // of whitespace in a column, or by a hard character.
        for breaker in [" xyzzy ", "\n\n", "\n \t \n", " / ", "\nxyzzy\n"] {
            let mut text = String::new();
            for (at, word) in words.iter().enumerate() {
                if at > 0 {
                    text.push_str(if at % 8 == 0 { breaker } else { "\n" });
                }
                text.push_str(word);
            }
            assert_eq!(find(&text), [], "{breaker:?}: {text:?}");
        }
    }
}

#[test]
fn numbers_that_skip_or_exceed_the_phrase_do_not_make_a_numbered_layout() {
    // The words are written in reverse, so only the numbered layout can read them in order; the
    // phrase is one whose reverse is no phrase.
    let words = corpus_of(Language::English, 12)
        .into_iter()
        .map(|case| case.words.clone())
        .find(|words| {
            let reversed = words.iter().rev().copied().collect::<Vec<_>>();
            checksum::validate(&ids(&reversed)).is_empty()
        })
        .unwrap();
    let numbered = |numbers: &[usize]| {
        numbers
            .iter()
            .zip(&words)
            .rev()
            .map(|(number, word)| format!("{number}. {word}\n"))
            .collect::<String>()
    };
    let in_order = (1..=12).collect::<Vec<_>>();
    assert_eq!(find(&numbered(&in_order)).len(), 1);
    let mut skipping = in_order.clone();
    skipping[6..].iter_mut().for_each(|number| *number += 1);
    assert_eq!(find(&numbered(&skipping)), []);
    let shifted = (13..=24).collect::<Vec<_>>();
    assert_eq!(find(&numbered(&shifted)), []);
    let large = (25..=36).collect::<Vec<_>>();
    assert_eq!(find(&numbered(&large)), []);
    let zero_based = (0..12).collect::<Vec<_>>();
    assert_eq!(find(&numbered(&zero_based)), []);
}

/// Every way the false-positive corpus lays out a whole list.
fn list_layouts(list: &[&str]) -> Vec<String> {
    let mut layouts = vec![
        list.join("\n"),
        list.join(" "),
        list.join(", "),
        format!("[\"{}\"]", list.join("\", \"")),
        format!("[\n  \"{}\"\n]\n", list.join("\",\n  \"")),
        (1..)
            .zip(list)
            .map(|(number, word)| format!("{number}. {word}\n"))
            .collect(),
    ];
    for per_line in [12, 13, 15, 16, 18, 21, 24, 26] {
        layouts.push(
            list.chunks(per_line)
                .map(|chunk| chunk.join(" "))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    let mut wrapped = String::new();
    let mut line = 0;
    for word in list {
        if line + word.chars().count() + 1 > 80 {
            wrapped.push('\n');
            line = 0;
        } else if line > 0 {
            wrapped.push(' ');
            line += 1;
        }
        wrapped.push_str(word);
        line += word.chars().count();
    }
    layouts.push(wrapped);
    layouts
}

#[test]
fn no_wordlist_is_a_phrase_in_any_layout() {
    for language in Language::ALL {
        let list = words(language);
        let reversed = list.iter().rev().copied().collect::<Vec<_>>();
        for order in [&list, &reversed] {
            for text in list_layouts(order) {
                assert_eq!(find(&text), [], "{}", language.name());
            }
        }
    }
}

/// Prose, code and configuration that hold list words but no phrase.
const PROSE: &str = "\
Keep your recovery phrase offline. Write the twelve or twenty-four words on paper, in order, and \
store the sheet somewhere safe; never type them into a website, a chat or a support form. Anyone \
who has the words can move the funds in your wallet, from any device, at any time. A hardware \
wallet keeps the private key away from the computer, so malware on the computer cannot copy it.

If you think someone else has seen your seed phrase, create a new wallet on a clean device and \
move everything to it at once. Deleting a file is not enough: backups, sync folders and the \
recycle bin keep copies, and solid-state drives may keep old blocks long after a delete.

    fn main() {
        let total = items.iter().map(|item| item.price * item.quantity).sum::<u64>();
        println!(\"total: {total}\");
    }

[server]
host = \"example.invalid\"
port = 8080
timeout = 30
retry = true

2026-12-15 10:42:07 INFO  service started, version 0.1.0, profile windows10
2026-12-15 10:42:08 WARN  disk almost full: 2.1 GB free on volume C
2026-12-15 10:42:09 ERROR could not open file: access denied

Shopping list: milk, bread, apple, orange, butter, coffee, sugar, salt, pepper, rice, beans, \
tomato, potato, onion, garlic, lemon, honey, cheese.
";

#[test]
fn prose_code_and_logs_hold_no_phrase() {
    assert_eq!(find(PROSE), []);
}

#[test]
fn the_repository_documents_hold_no_phrase() {
    for (name, text) in [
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
fn a_finding_holds_no_word_of_the_phrase() {
    // `Phrase` holds numbers, positions and list names only. Its debug form, with those names
    // taken out, has no letter left, so no word of any phrase can be in it.
    let names = [
        "Phrase",
        "languages",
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
        "English",
        "Japanese",
        "Korean",
        "Spanish",
        "ChineseSimplified",
        "ChineseTraditional",
        "French",
        "Italian",
        "Czech",
        "Portuguese",
    ];
    for case in corpus() {
        let found = find(&case.words.join(" "));
        assert_eq!(found.len(), 1);
        let mut debug = format!("{found:?}");
        for name in names {
            debug = debug.replace(name, "");
        }
        assert!(!debug.chars().any(char::is_alphabetic), "{debug}");
    }
}

#[test]
fn an_empty_text_or_one_without_list_words_has_no_phrase() {
    for text in ["", "\n", "\r\n\r\n", "1. 2. 3.", "\u{FEFF}", "xyzzy plugh"] {
        assert_eq!(find(text), [], "{text:?}");
    }
}

/// Checks what every finding in any text must satisfy.
fn assert_well_formed(text: &str, found: &[Phrase]) {
    let mut previous_end = 0;
    for phrase in found {
        let Location {
            start,
            end,
            first,
            last,
        } = phrase.location;
        assert!(previous_end <= start && start < end && end <= text.len());
        previous_end = end;
        assert!([12, 15, 18, 21, 24].contains(&phrase.words));
        assert!(!phrase.languages.is_empty());
        let covered = &text[start..end];
        assert!(covered.starts_with(super::scan::is_word_char));
        assert!(covered.ends_with(super::scan::is_word_char));
        assert_eq!(first, position_at(text, start));
        let last_char = covered.chars().next_back().unwrap();
        assert_eq!(last, position_at(text, end - last_char.len_utf8()));
    }
}

/// Pieces that make texts with list words, numbers and every kind of gap.
fn piece() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => (0..2048_usize, 0..10_usize)
            .prop_map(|(index, language)| word(Language::ALL[language], index).to_owned()),
        1 => "[a-z]{1,8}",
        1 => (0..30_u32).prop_map(|number| format!("{number}.")),
        4 => prop::sample::select(vec![
            " ", "  ", "\t", "\n", "\r\n", "\r", "\n\n", ", ", ": ", ". ", "/", "|", "-", "\u{3000}",
            "\"", "#", "=", "\u{FEFF}",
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
        pieces in prop::collection::vec(piece(), 0..120),
    ) {
        let text = pieces.concat();
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn a_phrase_in_noise_is_found_once_where_it_is(
        entropy in prop::sample::select(vec![16_usize, 20, 24, 28, 32])
            .prop_flat_map(|len| prop::collection::vec(any::<u8>(), len)),
        language in 0..10_usize,
        name in prop::sample::select(vec![
            "spaces",
            "tabs and trailing newline",
            "commas",
            "lines",
            "crlf lines",
            "numbered lines",
            "arrows before numbers",
            "markdown table",
            "json array",
            "grid rows",
            "numbered grid columns",
        ]),
        before in "[ \t\r\n0-9.,:;/§!?%#*-]{0,12}",
        after in "[ \t\r\n0-9.,:;/§!?%#*-]{0,12}",
    ) {
        let language = Language::ALL[language];
        let words = encode(&entropy, language);
        let mut text = Text::default();
        text.raw(&before);
        let phrase = layout(name)(&words);
        let offset = text.text.len();
        text.text.push_str(&phrase.text);
        text.spans.extend(phrase.spans.iter().map(|&(start, end)| (start + offset, end + offset)));
        text.raw(&after);
        let expected = Phrase {
            languages: checksum::validate(&ids(&words)),
            words: words.len(),
            location: text.location(),
        };
        prop_assert!(expected.languages.contains(language));
        prop_assert_eq!(find(&text.text), vec![expected]);
    }
}
