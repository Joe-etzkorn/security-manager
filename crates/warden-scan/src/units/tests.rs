//! The units of a text, with its escapes resolved and as it is.

use super::*;

/// The units of `text` from its start, as (character, offset).
fn read(text: &str) -> Vec<(char, usize)> {
    units(text, 0).map(|unit| (unit.char, unit.at)).collect()
}

#[test]
fn characters_are_units_at_their_offsets() {
    assert_eq!(read("aé日\n"), [('a', 0), ('é', 1), ('日', 3), ('\n', 6)]);
    assert_eq!(read(""), []);
}

#[test]
fn escapes_stand_for_their_character() {
    assert_eq!(read("a\\nb"), [('a', 0), ('\n', 1), ('b', 3)]);
    assert_eq!(read("\\r\\n\\t"), [('\r', 0), ('\n', 2), ('\t', 4)]);
    assert_eq!(read("x\\/y"), [('x', 0), ('/', 1), ('y', 3)]);
    assert_eq!(
        read("\\u002B\\u002b\\u000A"),
        [('+', 0), ('+', 6), ('\n', 12)]
    );
    assert_eq!(read("\\u00e9"), [('é', 0)]);
}

#[test]
fn up_to_eight_backslashes_start_one_escape() {
    assert_eq!(read("\\\\n"), [('\n', 0)]);
    assert_eq!(read("\\\\\\\\n-"), [('\n', 0), ('-', 5)]);
    let eight = format!("{}n-", "\\".repeat(8));
    assert_eq!(read(&eight), [('\n', 0), ('-', 9)]);
    // Nine backslashes are no escape: one backslash unit, and the character after them is itself.
    let nine = format!("{}n", "\\".repeat(9));
    assert_eq!(read(&nine), [('\\', 0), ('n', 9)]);
}

#[test]
fn other_escapes_give_a_backslash() {
    for text in [
        "\\x41", "\\\"", "\\", "\\u00", "\\u+041", "\\u-041", "\\uD800", "\\u12G4", "\\é",
    ] {
        assert_eq!(read(text)[0], ('\\', 0), "{text}");
    }
}

#[test]
fn units_start_where_they_are_asked() {
    let text = "ab\\ncd";
    let from: Vec<(char, usize)> = units(text, 2).map(|unit| (unit.char, unit.at)).collect();
    assert_eq!(from, [('\n', 2), ('c', 4), ('d', 5)]);
}

#[test]
fn plain_units_are_the_characters_as_they_are() {
    let text = "C:\\new\\u0041\\\\n é\\";
    let read: Vec<(char, usize)> = plain(text, 0).map(|unit| (unit.char, unit.at)).collect();
    let expected: Vec<(char, usize)> = text.char_indices().map(|(at, c)| (c, at)).collect();
    assert_eq!(read, expected);
    assert_eq!(read.iter().filter(|&&(c, _)| c == '\\').count(), 5);
    let from: Vec<(char, usize)> = plain("aé\\n", 1).map(|unit| (unit.char, unit.at)).collect();
    assert_eq!(from, [('é', 1), ('\\', 3), ('n', 4)]);
}
