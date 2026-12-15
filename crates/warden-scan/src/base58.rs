//! Private keys written in Base58Check (UT-DET-wif, `THREAT_MODEL.md` T14).
//!
//! [`find`] reports the private keys that Bitcoin, and the coins built on its formats, write in
//! Base58Check, the encoding of their addresses and keys:
//!
//! - **WIF**, the Wallet Import Format of a single key, as wallets export one key at a time.
//! - **Extended private keys** of BIP-32 (`xprv`, `yprv`, `zprv`, `tprv` and the like). One holds
//!   a key and the chain code that derives every key below it, often a whole wallet.
//! - **Encrypted keys** of BIP-38 (`6P…`), which a passphrase protects. Whoever copies one can
//!   try passphrases offline for as long as they like, so a weak passphrase does not protect it.
//!
//! A finding holds the format and the place of the key, never a character of it.
//!
//! # Reading
//!
//! A candidate is a run of 51 to 112 ASCII letters and digits with no ASCII letter or digit on
//! either side, all of them in the Base58 alphabet. Any other character, such as a quote, `=`,
//! `:`, `_`, `-`, a space or a line break, ends a run. The run is decoded, and it is a key when
//! its last four bytes are the first four of the double SHA-256 of the others (the Base58Check
//! checksum) and the others have one of these layouts:
//!
//! - **WIF**, 33 bytes: a version from `0x80` to `0xff`, then the key.
//! - **Compressed WIF**, 34 bytes: the same, then `0x01`.
//! - **Extended private key**, 78 bytes: the version (4 bytes), the depth, the parent fingerprint
//!   (4 bytes), the child number (4 bytes), the chain code (32 bytes), `0x00`, then the key.
//! - **Encrypted key**, 39 bytes: `0x01 0x42` and a flag of `0xc0` or `0xe0`, or `0x01 0x43` and a
//!   flag with no bit set but `0x20` and `0x04`; then 36 bytes.
//!
//! A key is 32 bytes, a big-endian number from 1 to n − 1, n being the order of the secp256k1
//! group: wallets take no other value. The lengths follow from the layouts: a WIF key is 51 or 52
//! characters long, an encrypted key 58, and an extended key 82 to 112.
//!
//! Bitcoin's WIF version is 128 above the version of its addresses: `0x80`, and `0xef` on its test
//! networks, whose addresses have version 111. The coins built on Bitcoin keep that rule, so their
//! versions are `0x80` or more too, while most Base58Check formats of the same lengths, such as
//! most Tezos hashes, start with a lower byte. An extended key may have any version, since coins
//! and wallets register their own (SLIP-132): the `0x00` before the key tells a private key from a
//! public one, which starts with `0x02` or `0x03` there. Text that is not a key passes the
//! checksum one time in about 4 billion, and must then have one of the layouts too.
//!
//! # Limits
//!
//! Not found (`THREAT_MODEL.md` §15.1): keys broken over lines or into groups of characters, keys
//! that touch another ASCII letter or digit, keys of coins whose WIF version is below `0x80`, and
//! keys written in other encodings, such as hexadecimal or the mini private keys of physical
//! coins. Keys written in Base58 without a checksum, such as Solana's, cannot be told from other
//! data this way. Three kinds of Tezos hash (`Lo`, `Lr` and `bm`) start with `0x80` or more and
//! read as a compressed WIF key when their last byte is `0x01`, one time in 256
//! (`THREAT_MODEL.md` §15.2).
//!
//! # Memory
//!
//! The text belongs to the caller. The detector wipes the bytes it decodes from each candidate and
//! the SHA-256 digests of the checksum; the SHA-256 state wipes itself when it is dropped.

mod decode;

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use zeroize::Zeroizing;

use crate::location::{Line, Location, Position, lines};
use decode::{CAPACITY, checked, decode};

/// Fewest characters a key has: those of a WIF key. Its 37 bytes start with `0x80` or more, so
/// they make a number from 2^295 to 2^296 − 1, which has 51 digits in base 58 (58^50 < 2^295 and
/// 2^296 < 58^51).
const MIN_LEN: usize = 51;

/// Most characters a key has: those of an extended key whose version starts with `0xff`. Its 82
/// bytes make a number below 2^656 < 58^112, so it has at most 112 digits. Each leading zero byte
/// is written as one `1` and leaves a number of a byte less, so k of them take at most
/// k + ⌈1.37 (82 − k)⌉ characters, which is 112 or less too.
const MAX_LEN: usize = 112;

/// The order n of the secp256k1 group, big-endian: a private key is from 1 to n − 1.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// A private key found in a text. It holds the key's format and place, never a character of the
/// key, so it can be logged and reported as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    /// How the key is written.
    pub format: Format,
    /// From the key's first character to its last.
    pub location: Location,
}

/// How a key is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// A key in Wallet Import Format.
    Wif {
        /// The first byte: `0x80` for Bitcoin, `0xef` for its test networks, and another value
        /// of `0x80` or more for another coin.
        version: u8,
        /// Whether the key ends with `0x01`, which tells wallets to use its compressed public key.
        compressed: bool,
    },
    /// A BIP-32 extended private key.
    Extended {
        /// The first four bytes, big-endian: `0x0488ade4` for `xprv`, `0x04358394` for `tprv`,
        /// and the values that SLIP-132 and the wallets of other coins register.
        version: u32,
    },
    /// A BIP-38 key encrypted with a passphrase.
    Encrypted,
}

/// Every private key in `text`, in text order. The keys do not overlap.
#[must_use]
pub fn find(text: &str) -> Vec<Key> {
    let mut keys = Vec::new();
    for line in lines(text) {
        // The byte offset and the column of the first character of the current run.
        let mut run: Option<(usize, usize)> = None;
        for (column, (offset, c)) in (1..).zip(line.text.char_indices()) {
            if c.is_ascii_alphanumeric() {
                run = run.or(Some((offset, column)));
            } else if let Some(start) = run.take() {
                check(&line, start, offset, &mut keys);
            }
        }
        if let Some(start) = run {
            check(&line, start, line.text.len(), &mut keys);
        }
    }
    keys
}

/// Checks the run of `line` that starts at byte `offset` and column `column` and ends before byte
/// `end`, and records it if it is a key. The run is ASCII, so it has a column per byte.
fn check(line: &Line<'_>, (offset, column): (usize, usize), end: usize, keys: &mut Vec<Key>) {
    let Some(run) = line.text.as_bytes().get(offset..end) else {
        return;
    };
    if !(MIN_LEN..=MAX_LEN).contains(&run.len()) {
        return;
    }
    // Wiped when it goes out of scope: it holds the key of a candidate that is one.
    let mut bytes = Zeroizing::new([0_u8; CAPACITY]);
    if let Some(format) = decode(run, &mut bytes).and_then(checked).and_then(format) {
        keys.push(Key {
            format,
            location: Location {
                start: line.start + offset,
                end: line.start + end,
                first: Position {
                    line: line.number,
                    column,
                },
                last: Position {
                    line: line.number,
                    // At least 51 characters, so at least 50 columns past the first.
                    column: column + (run.len() - 1),
                },
            },
        });
    }
}

/// The format of a key whose Base58Check payload, the bytes before the checksum, is `payload`, or
/// `None` when the payload is no key.
fn format(payload: &[u8]) -> Option<Format> {
    match payload.len() {
        33 | 34 => wif(payload),
        39 => encrypted(payload),
        78 => extended(payload),
        _ => None,
    }
}

/// A WIF key: a version of `0x80` or more, the key, and `0x01` when the public key is compressed.
fn wif(payload: &[u8]) -> Option<Format> {
    let (&version, rest) = payload.split_first()?;
    let (key, compressed) = match rest {
        [key @ .., 0x01] if key.len() == 32 => (key, true),
        key => (key, false),
    };
    (version >= 0x80 && in_range(key)).then_some(Format::Wif {
        version,
        compressed,
    })
}

/// A BIP-32 extended private key: the version, 41 bytes of depth, parent fingerprint, child number
/// and chain code, then `0x00` and the key. A public key has `0x02` or `0x03` in place of the
/// `0x00`, and its key is a point, not a number.
fn extended(payload: &[u8]) -> Option<Format> {
    let (version, rest) = payload.split_first_chunk::<4>()?;
    let (_, data) = rest.split_at_checked(41)?;
    let (&marker, key) = data.split_first()?;
    (marker == 0x00 && in_range(key)).then_some(Format::Extended {
        version: u32::from_be_bytes(*version),
    })
}

/// A BIP-38 encrypted key: the prefix `0x01 0x42`, whose flag has its two top bits set, or the
/// prefix `0x01 0x43` (a key made with EC multiplication), whose flag has them clear. The flag's
/// other bits are `0x20` (compressed public key) and, after `0x01 0x43` only, `0x04` (lot and
/// sequence numbers); BIP-38 requires every other bit to be 0.
fn encrypted(payload: &[u8]) -> Option<Format> {
    match payload {
        [0x01, 0x42, 0xc0 | 0xe0, ..] => Some(Format::Encrypted),
        [0x01, 0x43, flag, ..] if flag & !0x24 == 0 => Some(Format::Encrypted),
        _ => None,
    }
}

/// Whether `key` is 32 bytes holding a big-endian number from 1 to n − 1.
fn in_range(key: &[u8]) -> bool {
    key.len() == ORDER.len() && key.iter().any(|&byte| byte != 0) && key < ORDER.as_slice()
}
