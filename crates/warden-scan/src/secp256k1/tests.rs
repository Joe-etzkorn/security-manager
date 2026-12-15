//! The range of private keys: from 1 to n − 1, 32 bytes long, compared as big-endian numbers.

use super::*;

/// `ORDER` with byte `index` set to `value`.
fn order_with(index: usize, value: u8) -> [u8; 32] {
    let mut key = ORDER;
    key[index] = value;
    key
}

#[test]
fn keys_from_1_to_n_minus_1_are_in_range_and_others_are_not() {
    let mut one = [0; 32];
    one[31] = 1;
    // `ORDER` ends with 0x41, and its bytes 15 and 16 are 0xfe and 0xba.
    for (key, valid) in [
        ([0; 32], false),
        (one, true),
        (order_with(31, 0x40), true),
        (ORDER, false),
        (order_with(31, 0x42), false),
        (order_with(15, 0xfd), true),
        (order_with(16, 0xbb), false),
        ([0xff; 32], false),
    ] {
        assert_eq!(in_range(&key), valid, "{key:02x?}");
    }
}

#[test]
fn a_key_has_32_bytes() {
    let mut one = [0; 33];
    one[32] = 1;
    for key in [&one[1..32], &one[..], &[][..], &[1][..]] {
        assert!(!in_range(key), "{key:02x?}");
    }
    assert!(in_range(&one[1..]));
}
