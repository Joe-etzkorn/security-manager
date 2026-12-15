//! Test data shared by the tests of the key detector: the vectors, an encoder written apart from
//! the detector's decoder, and keys made at test time.
//!
//! The encoder divides by 58 where the decoder multiplies by it, and it is checked against every
//! key whose bytes the vectors give, so tests can write keys of any format from bytes they choose.
//! It only ever encodes the vectors' keys and bytes made from the SHA-256 of a fixed label, so
//! every key the tests use is public or made at test time and never stored.

use std::sync::OnceLock;

use sha2::{Digest as _, Sha256};

use super::Format;
use super::decode::ALPHABET;

/// One row of `testdata/base58/vectors.tsv`.
pub(super) struct Vector {
    /// The file the string comes from.
    pub(super) source: &'static str,
    /// The string.
    pub(super) string: &'static str,
    /// What the detector reports for the string alone, or `None` when it reports nothing.
    pub(super) finding: Option<Format>,
    /// The key the string holds, when the source gives it.
    pub(super) key: Option<[u8; 32]>,
}

/// Every vector (`testdata/base58/README.md`).
pub(super) fn vectors() -> &'static [Vector] {
    static VECTORS: OnceLock<Vec<Vector>> = OnceLock::new();
    VECTORS.get_or_init(|| {
        include_str!("../../testdata/base58/vectors.tsv")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let [source, string, finding, key] = line.split('\t').collect::<Vec<_>>()[..]
                else {
                    panic!("malformed row {line:?}");
                };
                Vector {
                    source,
                    string,
                    finding: finding_named(finding),
                    key: (key != "-").then(|| hex(key)),
                }
            })
            .collect()
    })
}

/// The finding that a `finding` cell names.
fn finding_named(cell: &str) -> Option<Format> {
    match cell.split(' ').collect::<Vec<_>>()[..] {
        ["none"] => None,
        ["encrypted"] => Some(Format::Encrypted),
        ["wif", version, form] => Some(Format::Wif {
            version: u8::from_str_radix(version, 16).unwrap(),
            compressed: match form {
                "compressed" => true,
                "uncompressed" => false,
                _ => panic!("unknown WIF form {form:?}"),
            },
        }),
        ["extended", version] => Some(Format::Extended {
            version: u32::from_str_radix(version, 16).unwrap(),
        }),
        _ => panic!("unknown finding {cell:?}"),
    }
}

/// The 32 bytes that 64 hexadecimal digits spell.
fn hex(digits: &str) -> [u8; 32] {
    assert_eq!(digits.len(), 64, "{digits}");
    let mut bytes = [0; 32];
    for (byte, pair) in bytes.iter_mut().zip(digits.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    bytes
}

/// The Base58 form of `bytes`: a `1` for each leading zero byte, then the other bytes as a
/// big-endian number written in base 58, most significant digit first.
pub(super) fn encode(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    let mut number = bytes[zeros..].to_vec();
    // Digits, least significant first.
    let mut digits = Vec::new();
    while !number.is_empty() {
        // Divides the number by 58, most significant byte first, dropping leading zeros.
        let mut remainder = 0_u32;
        let mut quotient = Vec::with_capacity(number.len());
        for &byte in &number {
            let value = remainder * 256 + u32::from(byte);
            if !quotient.is_empty() || value >= 58 {
                quotient.push(u8::try_from(value / 58).unwrap());
            }
            remainder = value % 58;
        }
        digits.push(ALPHABET[usize::try_from(remainder).unwrap()]);
        number = quotient;
    }
    let mut text = "1".repeat(zeros);
    text.extend(digits.iter().rev().map(|&digit| char::from(digit)));
    text
}

/// The Base58Check form of `payload`: the payload, then the first four bytes of its double
/// SHA-256.
pub(super) fn check_encode(payload: &[u8]) -> String {
    let checksum = Sha256::digest(Sha256::digest(payload));
    encode(&[payload, &checksum[..4]].concat())
}

/// `len` bytes made from the SHA-256 of `label` and a counter.
pub(super) fn bytes(label: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    for (counter, chunk) in out.chunks_mut(32).enumerate() {
        let digest = Sha256::digest(format!("warden-scan test key {label} {counter}"));
        chunk.copy_from_slice(&digest[..chunk.len()]);
    }
    out
}

/// A key made from `label`. It is below the group order, as a key must be: a 256-bit hash is above
/// it with a probability below 2^-127, and the tests that use it would show it.
pub(super) fn key(label: &str) -> [u8; 32] {
    bytes(label, 32).try_into().unwrap()
}

/// A WIF key: the version, the key and, when `compressed`, `0x01`.
pub(super) fn wif(version: u8, key: &[u8; 32], compressed: bool) -> String {
    let mut payload = vec![version];
    payload.extend_from_slice(key);
    if compressed {
        payload.push(0x01);
    }
    check_encode(&payload)
}

/// An extended key with this version, depth and key data: `0x00` and the key for a private key, as
/// [`private`] makes it, or a public key.
pub(super) fn extended(version: u32, depth: u8, data: &[u8; 33]) -> String {
    let mut payload = version.to_be_bytes().to_vec();
    payload.push(depth);
    // The parent fingerprint and child number, which BIP-32 wants zero at depth 0.
    if depth == 0 {
        payload.extend_from_slice(&[0; 8]);
    } else {
        payload.extend_from_slice(&bytes("parent fingerprint and child number", 8));
    }
    payload.extend_from_slice(&bytes("chain code", 32));
    payload.extend_from_slice(data);
    check_encode(&payload)
}

/// The key data of an extended private key: `0x00`, then the key.
pub(super) fn private(key: &[u8; 32]) -> [u8; 33] {
    let mut data = [0; 33];
    data[1..].copy_from_slice(key);
    data
}

/// An encrypted key with the prefix `0x01` and `prefix`, the flag `flag`, then 36 bytes.
pub(super) fn encrypted(prefix: u8, flag: u8) -> String {
    let mut payload = vec![0x01, prefix, flag];
    payload.extend_from_slice(&bytes("encrypted key", 36));
    check_encode(&payload)
}
