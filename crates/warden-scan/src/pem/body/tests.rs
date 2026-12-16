//! The units of a text with its escapes resolved, the length of a base64 body, and the bytes it
//! decodes only where they are asked for.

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

/// The number of bytes of the body at the start of `text`, if it is one.
fn len(text: &str) -> Option<usize> {
    Body::read(text, 0).map(|body| body.len())
}

#[test]
fn a_body_counts_the_bytes_of_its_base64() {
    assert_eq!(len("-"), Some(0));
    assert_eq!(len("QUJD-"), Some(3));
    assert_eq!(len("QUI=-"), Some(2));
    assert_eq!(len("QQ==-"), Some(1));
    assert_eq!(len("QUI-"), Some(2));
    assert_eq!(len("QQ-"), Some(1));
    assert_eq!(len("QUJDREVG-"), Some(6));
    assert_eq!(len("QU JD\n\tRE\r\nVG -"), Some(6));
    assert_eq!(len("QUJD\\nREVG\\r\\n-"), Some(6));
    assert_eq!(len("QU\\u002BD\\/EVG-"), Some(6));
    assert_eq!(len("QQ= =\n-"), Some(1));
}

#[test]
fn a_body_ends_at_a_dash_and_its_end_is_there() {
    let text = "QUJD\n-----END";
    assert_eq!(Body::read(text, 0).map(|body| body.end), Some(5));
    let escaped = "QUJD\\n-----END";
    assert_eq!(Body::read(escaped, 0).map(|body| body.end), Some(6));
}

#[test]
fn a_body_that_is_no_whole_number_of_bytes_is_not_one() {
    for text in [
        "Q-", "QUJDR-", "QQ=-", "QUI==-", "QQ===-", "QUJD=-", "QUJD==-", "=-", "==-",
    ] {
        assert_eq!(len(text), None, "{text}");
    }
}

#[test]
fn a_body_holds_nothing_but_base64_padding_and_spaces() {
    for text in [
        "QUJD",
        "",
        "QU@D-",
        "QU.D-",
        "QUJD:-",
        "QQ==QQ==-",
        "QQ==Q-",
        "QU\\x41D-",
        "QUJ\u{e9}-",
        // At most two `=`, even when more would fill a group of four.
        "QUJD====-",
        "QQ======-",
    ] {
        assert_eq!(len(text), None, "{text}");
    }
}

#[test]
fn an_escaped_dash_ends_a_body_at_its_escape() {
    let text = "QUJD\\u002D----END";
    assert_eq!(Body::read(text, 0).map(|body| body.end), Some(4));
}

/// The bytes of the body at the start of `text`.
fn bytes(text: &str) -> Bytes<'_> {
    Body::read(text, 0).map(|body| body.bytes()).unwrap()
}

#[test]
fn bytes_are_decoded_where_they_are_asked() {
    let mut decoded = bytes("QUJD\nREVG\\nR0g=-");
    assert_eq!(decoded.byte(0), Some(b'A'));
    assert_eq!(decoded.byte(1), Some(b'B'));
    assert_eq!(decoded.byte(4), Some(b'E'));
    assert_eq!(decoded.byte(7), Some(b'H'));
    assert_eq!(decoded.byte(8), None);
    let mut decoded = bytes("QUJDREVG-");
    assert_eq!(decoded.byte(5), Some(b'F'));
    assert_eq!(decoded.byte(6), None);
}

#[test]
fn every_value_of_a_base64_character_is_its_own() {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = format!("{alphabet}-");
    let mut decoded = bytes(&text);
    let expected: Vec<u8> = (0_u32..64)
        .collect::<Vec<_>>()
        .chunks(4)
        .flat_map(|group| {
            let bits = (group[0] << 18) | (group[1] << 12) | (group[2] << 6) | group[3];
            let [_, first, second, third] = bits.to_be_bytes();
            [first, second, third]
        })
        .collect();
    let actual: Vec<u8> = (0..48).map(|index| decoded.byte(index).unwrap()).collect();
    assert_eq!(actual, expected);
}

#[test]
fn bytes_are_asked_in_increasing_order() {
    let mut decoded = bytes("QUJDREVGR0hJ-");
    assert_eq!(decoded.byte(4), Some(b'E'));
    assert_eq!(decoded.byte(3), Some(b'D'));
    assert_eq!(decoded.byte(0), None);
    assert_eq!(decoded.byte(9), None);
    assert_eq!(decoded.byte(8), Some(b'I'));
}

#[test]
fn a_32_bit_number_is_big_endian_across_groups() {
    let mut decoded = bytes("AAAAAQEC/w==-");
    assert_eq!(decoded.u32(0), Some(1));
    assert_eq!(decoded.u32(3), Some(0x0101_02ff));
    let mut short = bytes("AAAAAQEC/w==-");
    assert_eq!(short.u32(4), None);
    assert_eq!(bytes("AAAA-").u32(usize::MAX), None);
}

#[test]
fn the_last_group_holds_the_bytes_its_characters_encode() {
    let mut two = bytes("QUJDQUI=-");
    assert_eq!(two.byte(4), Some(b'B'));
    assert_eq!(two.byte(5), None);
    let mut one = bytes("QUJDQQ-");
    assert_eq!(one.byte(3), Some(b'A'));
    assert_eq!(one.byte(4), None);
}
