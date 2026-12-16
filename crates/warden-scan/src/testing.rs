//! Helpers for the tests of the detectors that make keys at test time: bytes made from a label,
//! bytes written in base64 and as SSH strings, and the position of a character counted apart from
//! the detectors. No key made of them is anyone's.

use sha2::{Digest as _, Sha256};

use crate::location::Position;

/// The base64 alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `bytes` in base64, with padding.
pub(crate) fn base64(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0_u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                let sextet = (bits >> (18 - 6 * index)) & 63;
                text.push(char::from(ALPHABET[sextet as usize]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// `len` bytes made from `label`: SHA-256 digests of the label and a counter, end to end.
pub(crate) fn filler(label: &str, len: usize) -> Vec<u8> {
    (0_u32..)
        .flat_map(|counter| Sha256::digest(format!("warden-scan test {label} {counter}")))
        .take(len)
        .collect()
}

/// An SSH string: a big-endian 32-bit length, then `bytes`.
pub(crate) fn ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut string = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    string.extend_from_slice(bytes);
    string
}

/// The position of the character at byte `offset` of `text`, counted apart from the detectors.
pub(crate) fn position_at(text: &str, offset: usize) -> Position {
    let before = &text[..offset];
    // A carriage return and a line feed together are one break.
    let breaks = before.matches(['\r', '\n']).count() - before.matches("\r\n").count();
    let line_start = before.rfind(['\r', '\n']).map_or(0, |at| at + 1);
    Position {
        line: 1 + breaks,
        column: 1 + before[line_start..].chars().count(),
    }
}
