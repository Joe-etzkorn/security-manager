//! UT-CORE-hmac and PT-CORE-hmac (`THREAT_MODEL.md` T23): the integrity key against the RFC 4231
//! test vectors and against HMAC-SHA256 as RFC 2104 defines it, the refusal of every changed tag,
//! message and key, and its `Debug` form.

use proptest::prelude::*;
use sha2::{Digest as _, Sha256};

use super::*;

/// The bytes that `text` spells in hexadecimal.
fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "odd hexadecimal length");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// A key of at most [`KEY_LEN`] bytes, padded with zeros. RFC 2104 pads every key shorter than
/// the 64-byte block with zeros, so the padded key gives the same HMAC as the bytes alone.
fn padded(short: &[u8]) -> IntegrityKey {
    let mut bytes = [0; KEY_LEN];
    bytes[..short.len()].copy_from_slice(short);
    IntegrityKey::from_bytes(&bytes)
}

/// HMAC-SHA256 written out as RFC 2104 §2 defines it, from SHA-256 alone:
/// `H((K ^ opad) || H((K ^ ipad) || message))`, with K padded with zeros to the 64-byte block.
fn rfc_2104(key: &[u8; KEY_LEN], message: &[u8]) -> [u8; TAG_LEN] {
    let mut block = [0_u8; 64];
    block[..KEY_LEN].copy_from_slice(key);
    let inner_pad = block.map(|byte| byte ^ 0x36);
    let outer_pad = block.map(|byte| byte ^ 0x5c);
    let inner = Sha256::new()
        .chain_update(inner_pad)
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(outer_pad)
        .chain_update(inner)
        .finalize()
        .into()
}

/// The test cases of RFC 4231 §4 whose keys fit in [`KEY_LEN`] bytes: (key, data, HMAC-SHA256).
/// Cases 6 and 7 use 131-byte keys, which a 32-byte key cannot express.
const RFC_4231: [(&str, &str, &str); 4] = [
    (
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "4869205468657265",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    ),
    (
        "4a656665",
        "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    ),
    (
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "dddddddddddddddddddddddddddddddddddddddddddddddddd\
         dddddddddddddddddddddddddddddddddddddddddddddddddd",
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    ),
    (
        "0102030405060708090a0b0c0d0e0f10111213141516171819",
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\
         cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    ),
];

#[test]
fn the_tag_matches_the_rfc_4231_test_vectors() {
    for (key, data, expected) in RFC_4231 {
        let key = padded(&unhex(key));
        let data = unhex(data);
        let expected: [u8; TAG_LEN] = unhex(expected).try_into().unwrap();
        assert_eq!(key.tag(&data), expected);
        assert!(key.verify(&data, &expected));
    }
}

/// RFC 4231 test case 5 gives only the first 128 bits of its HMAC.
#[test]
fn the_tag_matches_the_truncated_rfc_4231_test_vector() {
    let key = padded(&unhex("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"));
    let tag = key.tag(&unhex("546573742057697468205472756e636174696f6e"));
    assert_eq!(tag[..16], unhex("a3b6167473100ee06e0c796c2955552b"));
}

#[test]
fn every_changed_bit_of_a_tag_is_refused() {
    let key = IntegrityKey::from_bytes(&[0x5a; KEY_LEN]);
    let message = b"warden.toml";
    let tag = key.tag(message);
    assert!(key.verify(message, &tag));
    for bit in 0..TAG_LEN * 8 {
        let mut changed = tag;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(!key.verify(message, &changed), "bit {bit}");
    }
}

#[test]
fn a_tag_verifies_only_its_own_message() {
    let key = IntegrityKey::from_bytes(&[0x5a; KEY_LEN]);
    let message = b"[guard]\nmode = \"audit\"\n";
    let tag = key.tag(message);
    for index in 0..message.len() {
        let mut changed = message.to_vec();
        changed[index] ^= 0x01;
        assert!(!key.verify(&changed, &tag), "byte {index}");
    }
    let mut longer = message.to_vec();
    longer.push(0);
    assert!(!key.verify(&longer, &tag));
    assert!(!key.verify(&message[..message.len() - 1], &tag));
    assert!(!key.verify(b"", &tag));
}

#[test]
fn a_tag_verifies_only_under_its_own_key() {
    let bytes = [0x5a; KEY_LEN];
    let message = b"allowlist.toml";
    let tag = IntegrityKey::from_bytes(&bytes).tag(message);
    for bit in 0..KEY_LEN * 8 {
        let mut other = bytes;
        other[bit / 8] ^= 1 << (bit % 8);
        let other = IntegrityKey::from_bytes(&other);
        assert_ne!(other.tag(message), tag, "bit {bit}");
        assert!(!other.verify(message, &tag), "bit {bit}");
    }
}

#[test]
fn the_key_never_shows_in_debug_output() {
    let key = IntegrityKey::from_bytes(&[0x5a; KEY_LEN]);
    assert_eq!(
        format!("{key:?}"),
        "IntegrityKey(SecretBox<[u8; 32]>([REDACTED]))"
    );
    assert_eq!(
        format!("{key:#?}"),
        "IntegrityKey(\n    SecretBox<[u8; 32]>([REDACTED]),\n)"
    );
}

proptest! {
    /// PT-CORE-hmac: the tag is HMAC-SHA256 as RFC 2104 defines it, for any key and for messages that
    /// end before, on and after the 64-byte block boundaries.
    #[test]
    fn the_tag_is_hmac_sha256(
        bytes in any::<[u8; KEY_LEN]>(),
        message in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let key = IntegrityKey::from_bytes(&bytes);
        let expected = rfc_2104(&bytes, &message);
        prop_assert_eq!(key.tag(&message), expected);
        prop_assert!(key.verify(&message, &expected));
    }
}
