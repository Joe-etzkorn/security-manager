//! The lines of a text: every kind of line break, empty lines, the end of the text, and byte
//! offsets past multi-byte characters.

use super::*;

/// The lines of `text` as (number, start, text).
fn split(text: &str) -> Vec<(usize, usize, &str)> {
    lines(text)
        .map(|line| (line.number, line.start, line.text))
        .collect()
}

#[test]
fn an_empty_text_has_no_line() {
    assert!(split("").is_empty());
}

#[test]
fn a_text_without_a_break_is_one_line() {
    assert_eq!(split("one line"), [(1, 0, "one line")]);
}

#[test]
fn every_kind_of_break_ends_a_line() {
    assert_eq!(
        split("lf\ncrlf\r\ncr\rlast"),
        [(1, 0, "lf"), (2, 3, "crlf"), (3, 9, "cr"), (4, 12, "last")]
    );
}

#[test]
fn a_final_break_adds_no_empty_line() {
    assert_eq!(split("a\n"), [(1, 0, "a")]);
    assert_eq!(split("a\r\n"), [(1, 0, "a")]);
    assert_eq!(split("a\r"), [(1, 0, "a")]);
}

#[test]
fn empty_lines_are_lines() {
    assert_eq!(split("\n"), [(1, 0, "")]);
    assert_eq!(split("a\n\nb"), [(1, 0, "a"), (2, 2, ""), (3, 3, "b")]);
    assert_eq!(split("\r\n\r\n"), [(1, 0, ""), (2, 2, "")]);
}

#[test]
fn a_line_feed_before_a_carriage_return_is_two_breaks() {
    assert_eq!(split("a\n\rb"), [(1, 0, "a"), (2, 2, ""), (3, 3, "b")]);
}

#[test]
fn offsets_count_bytes() {
    assert_eq!(
        split("é\n日本\nz"),
        [(1, 0, "é"), (2, 3, "日本"), (3, 10, "z")]
    );
}

/// The positions of `offsets` in `text`, asked in order, as (line, column).
fn positions(text: &str, offsets: &[usize]) -> Vec<(usize, usize)> {
    let mut positions = Positions::new(text);
    offsets
        .iter()
        .map(|&offset| {
            let position = positions.of(offset);
            (position.line, position.column)
        })
        .collect()
}

#[test]
fn an_offset_has_the_position_of_its_character() {
    let text = "ab\ncd\r\nef\rgh";
    let offsets: Vec<usize> = text
        .char_indices()
        .filter(|&(_, c)| c.is_ascii_alphabetic())
        .map(|(offset, _)| offset)
        .collect();
    assert_eq!(
        positions(text, &offsets),
        [
            (1, 1),
            (1, 2),
            (2, 1),
            (2, 2),
            (3, 1),
            (3, 2),
            (4, 1),
            (4, 2)
        ]
    );
}

#[test]
fn columns_count_characters_and_skipped_lines_count_too() {
    let text = "é日x\n\n\nz日本y";
    assert_eq!(
        positions(text, &[0, 2, 5, 9, 10, 16]),
        [(1, 1), (1, 2), (1, 3), (4, 1), (4, 2), (4, 4)]
    );
}

#[test]
fn an_offset_may_be_asked_again() {
    assert_eq!(
        positions("abc\ndef", &[1, 1, 2, 2, 5, 5]),
        [(1, 2), (1, 2), (1, 3), (1, 3), (2, 2), (2, 2)]
    );
}

#[test]
fn a_line_break_counts_a_column_per_byte() {
    assert_eq!(positions("ab\r\ncd", &[2, 3, 4]), [(1, 3), (1, 4), (2, 1)]);
}

#[test]
fn the_positions_of_a_text_without_lines_are_on_line_one() {
    assert_eq!(positions("", &[0]), [(1, 1)]);
}
