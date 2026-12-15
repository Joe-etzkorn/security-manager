//! Base58 decoding into a fixed buffer, and the Base58Check checksum.

#[cfg(test)]
mod tests;

use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

/// Most bytes a candidate may decode to: those of an extended key with its checksum.
pub(super) const CAPACITY: usize = 82;

/// The Base58 alphabet: the digits and the letters but `0`, `O`, `I` and `l`, in the order of
/// their values.
pub(super) const ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// The value of the Base58 character `c`, or `None` when `c` is not one.
fn digit(c: u8) -> Option<u32> {
    let value = ALPHABET.iter().position(|&letter| letter == c)?;
    u32::try_from(value).ok()
}

/// Decodes `run` into `out` and returns the bytes, which end `out`, or `None` when a character of
/// `run` is not Base58 or the bytes do not fit in [`CAPACITY`].
///
/// Each leading `1` stands for a zero byte, and the rest of `run` is a big-endian number in base
/// 58. The number is built in the last bytes of `out`, which is cleared first, so the zero bytes
/// before it are already in place when it is complete.
pub(super) fn decode<'out>(run: &[u8], out: &'out mut [u8; CAPACITY]) -> Option<&'out [u8]> {
    out.fill(0);
    let zeros = run.iter().take_while(|&&c| c == b'1').count();
    // Bytes of the number so far, at the end of `out`.
    let mut len = 0_usize;
    for &c in run.iter().skip(zeros) {
        // `carry` stays below 2^14: at most 57 + 255 × 58 before a shift by 8.
        let mut carry = digit(c)?;
        for byte in out.iter_mut().rev().take(len) {
            carry += u32::from(*byte) * 58;
            let [.., low] = carry.to_be_bytes();
            *byte = low;
            carry >>= 8;
        }
        while carry > 0 {
            // `None` once the number fills `out`.
            let byte = out.iter_mut().rev().nth(len)?;
            let [.., low] = carry.to_be_bytes();
            *byte = low;
            carry >>= 8;
            len += 1;
        }
    }
    let start = CAPACITY.checked_sub(zeros.checked_add(len)?)?;
    out.get(start..)
}

/// The bytes of `data` before its checksum when its last four bytes are the first four of the
/// double SHA-256 of the others, or `None`. Both digests are wiped, since they are made from a key
/// when `data` holds one.
pub(super) fn checked(data: &[u8]) -> Option<&[u8]> {
    let (payload, checksum) = data.split_last_chunk::<4>()?;
    let mut first = Sha256::digest(payload);
    let mut second = Sha256::digest(first.as_slice());
    let holds = second.first_chunk::<4>() == Some(checksum);
    first.as_mut_slice().zeroize();
    second.as_mut_slice().zeroize();
    holds.then_some(payload)
}
