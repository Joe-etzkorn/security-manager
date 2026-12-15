# Base58Check key vectors

`vectors.tsv` holds the strings that the tests of the private-key detector are checked against
(`src/base58/testing.rs`): 207 strings, 56 of them keys. They are public test material and protect
nothing. SHA-256: `5deb46ded7b38a2cd4a6a31bc264a2355dcce668fac2c11d26224d0d587e86c9`.

## Columns

The file is tab-separated: a header line that starts with `#`, then one string per line.

1. `source`: where the string comes from (see below).
2. `string`: the string.
3. `finding`: what the detector reports for the string alone. That is `wif`, the version in
   hexadecimal and `compressed` or `uncompressed`; `extended` and the version in hexadecimal;
   `encrypted`; or `none`.
4. `key`: the 32 bytes of a WIF key in hexadecimal, when its source gives them; `-` otherwise.

## Sources

Bitcoin Core files are taken at tag `v29.0`, commit `f490f5562d4b20857ef8d042c050763795fd43da`.

- `key_io_valid`, 70 rows: every string of
  [`src/test/data/key_io_valid.json`](https://github.com/bitcoin/bitcoin/blob/f490f5562d4b20857ef8d042c050763795fd43da/src/test/data/key_io_valid.json)
  (file SHA-256 `cb4978dd01e4d39300597706b131f6c0105ce1fa4c6e8fb20750d09d2ff7370e`). Its 16
  private keys are WIF keys: their `finding` comes from the file's `chain` and `isCompressed`
  fields, and their `key` from its key bytes. The 54 other strings are addresses and scripts.
- `key_io_invalid`, 69 rows: every string but the empty one of
  [`src/test/data/key_io_invalid.json`](https://github.com/bitcoin/bitcoin/blob/f490f5562d4b20857ef8d042c050763795fd43da/src/test/data/key_io_invalid.json)
  (file SHA-256 `c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d`). Bitcoin
  Core rejects all of them on every network. One is reported all the same: the string that
  starts with `6aLMfayK` is a well-formed WIF key with version `0xa6`. No Bitcoin network uses
  that version, and the detector reads it as it reads any version of `0x80` or more.
- `bip32_tests`, 50 rows: every string of
  [`src/test/bip32_tests.cpp`](https://github.com/bitcoin/bitcoin/blob/f490f5562d4b20857ef8d042c050763795fd43da/src/test/bip32_tests.cpp)
  (file SHA-256 `01046731af90eba11c4d1ed817ec7cdde937e60c7d96e449cf64de107d453797`), which are
  the test vectors of BIP-32. Test vectors 1 to 4 hold 17 extended private keys, all
  `extended 0488ade4`, and 17 extended public keys. Test vector 5 holds 16 keys that BIP-32 calls
  invalid. The detector reports the four whose key data is `0x00` and a key from 1 to n − 1,
  since each holds a usable private key: the one with an `xpub` version, the two at depth 0 with a
  parent fingerprint or a child number, and the one with the unknown version `0x01010101`. The
  other 12 have public key data, the key 0 or n, or a wrong checksum.
- `bip38`, 18 rows: the 9 test vectors of
  [BIP-38](https://github.com/bitcoin/bips/blob/c383715916d7c25d3840c9689b9c03eb00cfbfe4/bip-0038.mediawiki)
  at commit `c383715916d7c25d3840c9689b9c03eb00cfbfe4` (file SHA-256
  `4b9b605ceab78c69d209033db24f252730e680e0b351476f5163d67fc2063c85`), each as its encrypted key
  and as its WIF key, with the key bytes for the 8 vectors that give them.

The `finding` column was checked against a second implementation of the detector's rules, written
apart from it in Python. Each `key` was checked against the bytes its string decodes to.

The tests make more keys at run time from fixed labels and never store them.

## Licence

The Bitcoin Core files are under the MIT licence in [`LICENSE`](LICENSE), copied unchanged from
the `COPYING` file of the same commit. BIP-38 is in the public domain.
