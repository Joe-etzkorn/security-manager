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
