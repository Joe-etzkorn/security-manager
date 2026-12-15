//! UT-DET-bip39, scanner part: what the layout tests cannot see through `find`, such as the wiping
//! of the word indices that candidates hold.

use super::*;

#[test]
fn wiping_a_word_clears_its_indices() {
    // The indices are as secret as the word; its place in the text is not.
    let span = Span {
        start: 3,
        end: 10,
        first: Position { line: 1, column: 4 },
        last: Position {
            line: 1,
            column: 10,
        },
    };
    let mut word = Word {
        ids: [7; LANGUAGES],
        span,
    };
    word.zeroize();
    assert_eq!(word.ids, [0; LANGUAGES]);
    assert_eq!(word.span, span);
}

/// The gap made of `chars`.
fn gap(chars: &str) -> Gap {
    let mut gap = Gap::default();
    chars.chars().for_each(|c| gap.push(c));
    gap
}

#[test]
fn soft_gaps_that_separate_join_and_others_do_not() {
    for joining in [
        " ",
        "\t",
        "  ",
        ",",
        ", ",
        ";",
        " | ",
        "\u{3000}",
        "\u{3001}",
        "\u{FF0C}",
        "\", \"",
        "', '",
        " - ",
        " \u{2022} ",
        "\u{FEFF} ",
        " 2. ",
        "2:",
        " (3) ",
        " #4 ",
    ] {
        assert!(gap(joining).joins(), "{joining:?}");
    }
    // No separator, a label mark without a digit, or a hard character.
    for breaking in [
        "", "'", "-", "\u{2013}", ".", ":", "=", " : ", " . ", " = ", "/", "_", "!", "?", "@",
        "\\", "\u{3002}", "\u{FF1A}", " / ", "2 / ",
    ] {
        assert!(!gap(breaking).joins(), "{breaking:?}");
    }
}

#[test]
fn a_line_break_joins_by_the_characters_on_both_sides_of_it() {
    // A hard character on either side breaks the join; a label mark on either side needs a digit
    // on either side.
    for (suffix, prefix, joins) in [
        ("", "", true),
        (" ", "\t", true),
        (",", "", true),
        ("", "/ ", false),
        ("/", "", false),
        ("", "\u{2192} ", false),
        (":", "", false),
        ("", ": ", false),
        (":", "1. ", true),
        ("", "1. ", true),
        ("1.", "", true),
    ] {
        assert_eq!(
            Gap::across(&gap(suffix), &gap(prefix)).joins(),
            joins,
            "{suffix:?} then {prefix:?}"
        );
    }
}

#[test]
fn a_number_of_one_or_two_digits_from_1_to_24_marks_a_slot() {
    for (chars, slot) in [
        ("1. ", Some(0)),
        ("1) ", Some(0)),
        ("#1 ", Some(0)),
        (" 7: ", Some(6)),
        ("01. ", Some(0)),
        ("12. ", Some(11)),
        ("24. ", Some(23)),
        ("2. 3. ", Some(2)),
        ("\u{2192} 3. ", Some(2)),
        ("25. ", None),
        ("0. ", None),
        ("001. ", None),
        ("100. ", None),
        ("99999999999999999999. ", None),
        ("1/ ", None),
        ("3 \u{2192} ", None),
        ("", None),
        (" - ", None),
    ] {
        assert_eq!(gap(chars).slot(), slot, "{chars:?}");
    }
}

#[test]
fn only_whitespace_is_invisible() {
    for (chars, visible) in [
        ("", false),
        (" \t ", false),
        ("\u{3000}", false),
        ("-----", true),
        ("|---|", true),
        ("\u{FEFF}", true),
        (" 1 ", true),
    ] {
        assert_eq!(gap(chars).visible, visible, "{chars:?}");
    }
}
