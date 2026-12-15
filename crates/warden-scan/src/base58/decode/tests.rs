//! UT-DET-wif and PT-DET-wif, decoder part: Base58 decoding against the encoder of the tests, its
//! limits, and the Base58Check checksum.

use proptest::prelude::*;
use sha2::{Digest as _, Sha256};

use super::super::testing::{check_encode, encode};
use super::*;

/// The bytes `run` decodes to.
fn decoded(run: &str) -> Option<Vec<u8>> {
    let mut out = [0xa5; CAPACITY];
    decode(run.as_bytes(), &mut out).map(<[u8]>::to_vec)
}

#[test]
fn leading_ones_are_zero_bytes_and_the_rest_a_number_in_base_58() {
    for (run, bytes) in [
        ("", &[][..]),
        ("1", &[0]),
        ("111", &[0, 0, 0]),
        ("2", &[1]),
        ("z", &[57]),
        ("21", &[58]),
        ("5Q", &[255]),
        ("LUw", &[1, 0, 0]),
        ("1112", &[0, 0, 0, 1]),
        ("11LUw", &[0, 0, 1, 0, 0]),
    ] {
        assert_eq!(decoded(run).as_deref(), Some(bytes), "{run}");
    }
}

#[test]
fn every_character_of_the_alphabet_has_its_value() {
    for (value, &c) in (0_u8..).zip(ALPHABET) {
        let run = [b'2', c];
        // `2` is 1, so the run is 58 + value.
        let expected = 58 + u32::from(value);
        let mut out = [0; CAPACITY];
        let bytes = decode(&run, &mut out).unwrap();
        let number = bytes
            .iter()
            .fold(0_u32, |n, &byte| n * 256 + u32::from(byte));
        assert_eq!(number, expected, "{}", char::from(c));
    }
}

#[test]
fn characters_outside_the_alphabet_are_refused() {
    for c in 0..=u8::MAX {
        if ALPHABET.contains(&c) {
            continue;
        }
        for run in [vec![c], vec![b'2', c, b'2'], vec![b'1', c]] {
            let mut out = [0; CAPACITY];
            assert_eq!(decode(&run, &mut out), None, "{c:#04x}");
        }
    }
    for text in ["0", "O", "I", "l", "+", "/", "=", " "] {
        assert_eq!(decoded(&format!("5HueCGU8{text}")), None, "{text}");
    }
}

#[test]
fn up_to_82_bytes_decode_and_more_are_refused() {
    let largest = [0xff; CAPACITY];
    let run = encode(&largest);
    assert_eq!(run.len(), 112);
    assert_eq!(decoded(&run).as_deref(), Some(&largest[..]));
    let zeros = [0; CAPACITY];
    assert_eq!(decoded(&encode(&zeros)).as_deref(), Some(&zeros[..]));
    for too_long in [
        vec![1; CAPACITY + 1],
        vec![0; CAPACITY + 1],
        [&[0][..], &largest].concat(),
        [&largest[..], &[0]].concat(),
    ] {
        assert_eq!(decoded(&encode(&too_long)), None, "{too_long:?}");
    }
    assert_eq!(decoded(&"z".repeat(113)), None);
}

#[test]
fn a_checksum_is_the_start_of_the_double_sha256() {
    for payload in [&b""[..], b"\x80", &[0x80; 33], &[7; 78]] {
        let mut out = [0; CAPACITY];
        let data = decode(check_encode(payload).as_bytes(), &mut out).unwrap();
        assert_eq!(checked(data), Some(payload));
        // Any changed bit of the payload or of the checksum breaks it.
        for at in 0..data.len() {
            for bit in 0..8 {
                let mut changed = data.to_vec();
                changed[at] ^= 1 << bit;
                assert_eq!(checked(&changed), None, "{payload:?} byte {at} bit {bit}");
            }
        }
    }
    // A single SHA-256 is not the checksum.
    let payload = [0x80; 33];
    let single = Sha256::digest(payload);
    assert_eq!(checked(&[&payload[..], &single[..4]].concat()), None);
    // Four bytes or fewer hold no payload, or hold an empty one.
    let empty = Sha256::digest(Sha256::digest(b""));
    assert_eq!(checked(&empty[..4]), Some(&b""[..]));
    for short in [&b""[..], b"\x00", b"\x00\x00\x00"] {
        assert_eq!(checked(short), None);
    }
}

proptest! {
    #[test]
    fn decoding_inverts_the_encoder(
        zeros in 0..4_usize,
        rest in prop::collection::vec(any::<u8>(), 0..=CAPACITY - 4),
    ) {
        let bytes = [vec![0; zeros], rest].concat();
        prop_assert_eq!(decoded(&encode(&bytes)), Some(bytes));
    }
}
