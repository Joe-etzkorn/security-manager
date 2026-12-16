//! The bytes of base64 text, decoded only where they are asked for and never past their count.

use super::*;
use crate::units::units;

/// A reader of the `total` bytes of the base64 text at the start of `text`.
fn bytes(text: &str, total: usize) -> Bytes<'_> {
    Bytes::new(units(text, 0), total)
}

#[test]
fn bytes_are_decoded_where_they_are_asked() {
    let mut decoded = bytes("QUJD\nREVG\\nR0g=-", 8);
    assert_eq!(decoded.byte(0), Some(b'A'));
    assert_eq!(decoded.byte(1), Some(b'B'));
    assert_eq!(decoded.byte(4), Some(b'E'));
    assert_eq!(decoded.byte(7), Some(b'H'));
    assert_eq!(decoded.byte(8), None);
    let mut decoded = bytes("QUJDREVG-", 6);
    assert_eq!(decoded.byte(5), Some(b'F'));
    assert_eq!(decoded.byte(6), None);
}

#[test]
fn every_value_of_a_base64_character_is_its_own() {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = format!("{alphabet}-");
    let mut decoded = bytes(&text, 48);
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
    let mut decoded = bytes("QUJDREVGR0hJ-", 9);
    assert_eq!(decoded.byte(4), Some(b'E'));
    assert_eq!(decoded.byte(3), Some(b'D'));
    assert_eq!(decoded.byte(0), None);
    assert_eq!(decoded.byte(9), None);
    assert_eq!(decoded.byte(8), Some(b'I'));
}

#[test]
fn a_32_bit_number_is_big_endian_across_groups() {
    let mut decoded = bytes("AAAAAQEC/w==-", 7);
    assert_eq!(decoded.u32(0), Some(1));
    assert_eq!(decoded.u32(3), Some(0x0101_02ff));
    let mut short = bytes("AAAAAQEC/w==-", 7);
    assert_eq!(short.u32(4), None);
    assert_eq!(bytes("AAAA-", 3).u32(usize::MAX), None);
}

#[test]
fn the_last_group_holds_the_bytes_its_characters_encode() {
    let mut two = bytes("QUJDQUI=-", 5);
    assert_eq!(two.byte(4), Some(b'B'));
    assert_eq!(two.byte(5), None);
    let mut one = bytes("QUJDQQ-", 4);
    assert_eq!(one.byte(3), Some(b'A'));
    assert_eq!(one.byte(4), None);
}

#[test]
fn no_byte_past_the_count_is_decoded_whatever_follows() {
    let mut three = bytes("QUJD\nREVG", 3);
    assert_eq!(three.byte(2), Some(b'C'));
    assert_eq!(three.byte(3), None);
    assert_eq!(bytes("QUJD\nREVG", 3).u32(0), None);
    let mut four = bytes("QUJDREVG", 4);
    assert_eq!(four.byte(3), Some(b'D'));
    assert_eq!(four.byte(4), None);
}

#[test]
fn spaces_tabs_and_line_breaks_are_passed_over() {
    let mut spaced = bytes("QU JD\n\tRE\r\nVG", 6);
    assert_eq!(spaced.byte(2), Some(b'C'));
    assert_eq!(spaced.byte(5), Some(b'F'));
}

#[test]
fn a_single_character_holds_no_byte() {
    let mut single = bytes("QUJDQ-", 5);
    assert_eq!(single.byte(2), Some(b'C'));
    assert_eq!(single.byte(3), None);
    assert_eq!(single.byte(4), None);
}
