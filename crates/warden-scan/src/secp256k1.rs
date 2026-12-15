//! The private keys of secp256k1, the curve of Bitcoin, Ethereum and the coins built on their
//! formats, shared by the detectors that read such keys.

#[cfg(test)]
mod tests;

/// The order n of the secp256k1 group, big-endian: a private key is from 1 to n − 1.
pub(crate) const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Whether `key` is 32 bytes holding a big-endian number from 1 to n − 1: a value wallets accept
/// as a private key.
pub(crate) fn in_range(key: &[u8]) -> bool {
    key.len() == ORDER.len() && key.iter().any(|&byte| byte != 0) && key < ORDER.as_slice()
}
