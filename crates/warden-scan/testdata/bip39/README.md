# BIP-39 test vectors

`vectors.tsv` holds the phrases that the tests of the recovery-phrase detector are built on
(`src/bip39/testing.rs`): 320 phrases, 32 for each of the ten lists. They are public test
material made from fixed entropy and protect nothing. SHA-256: `0a4a45b4500ee7c52c13ff63f2edea09a0a4b0ef4364f0ff52487d3d3e847d3c`.

## Columns

The file is tab-separated: a header line that starts with `#`, then one phrase per line.

1. `language`: the list the phrase is made from, named as its file in `data/bip39`.
2. `origin`: `official` or `generated` (see below).
3. `entropy`: the entropy the phrase encodes, in hexadecimal.
4. `phrase`: the phrase as python-mnemonic writes it, in NFKD form, with its words separated by
   U+3000 for Japanese and by a space otherwise.
5. `valid in`: every list in which the phrase is valid, comma-separated, in BIP-39 order.

## Origin

- `official`, 240 rows: the entropy and the phrase of every vector in
  [`vectors.json`](https://github.com/trezor/python-mnemonic/blob/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json)
  of python-mnemonic, the BIP-39 reference implementation, at commit
  `b57a5ad77a981e743f4167ab2f7927a55c1e82a8` (file SHA-256
  `fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8`). That is 24 vectors of 12,
  18 and 24 words for each of the ten lists. The file's Russian and Turkish lists, which BIP-39
  does not define, are left out, and so are the seed and extended private key of each vector.
- `generated`, 80 rows: phrases of 15 and 21 words, which `vectors.json` does not have. Each is
  made with python-mnemonic 0.21 (`Mnemonic(language).to_mnemonic(entropy)`) from 20 or 28 bytes
  of `00`, `7f`, `80` or `ff`.

The `valid in` column comes from python-mnemonic 0.21: a list is named when every word is in it
and `Mnemonic(list).check(phrase)` holds.

The tests check every row against an encoder and a decoder written apart from the detector. Half
of the phrases repeat their words too much to be reported: those made from all-zero or all-one
entropy, and those of 18 words or more made from a repeated byte. The tests use them as false
positives. The tests also make more phrases from fixed labels at run time and never store them.

## Licence

`vectors.json` is part of python-mnemonic, which is under the MIT licence in
[`LICENSE`](LICENSE), copied from it unchanged.
