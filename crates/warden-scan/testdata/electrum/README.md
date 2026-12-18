# Electrum seed vectors

`vectors.tsv` holds the seeds that the tests of the Electrum seed detector are built on
(`src/electrum/testing.rs`): every seed of Electrum's own seed tests, 36 rows. They are public
test material published with Electrum and protect nothing. SHA-256:
`f63ae31b38466e0d81a0738a753d9f8828b4ca8edba247ec85c903453be0b8df`.

## Columns

The file is tab-separated: a header line that starts with `#`, then one seed per line.

1. `line`: the line of the seed in `tests/test_mnemonic.py`.
2. `case`: the test case, `SEED_TEST_CASES[<key>]` or `Test_seeds.mnemonics`.
3. `type`: the type Electrum gives the seed (`calc_seed_type`): `standard`, `segwit`, `2fa`,
   `2fa_segwit` or `old`, and `-` when Electrum takes it for no seed.
4. `words`: the number of words.
5. `seed`: the seed as the test file writes it, with the spaces around it. The Spanish and
   Japanese seeds are in NFKD form, as the file writes them.

## Origin

[`tests/test_mnemonic.py`](https://github.com/spesmilo/electrum/blob/397b390ddacdd891c4f7a284ee15598bde53299e/tests/test_mnemonic.py)
of Electrum at commit `397b390ddacdd891c4f7a284ee15598bde53299e` (file SHA-256
`618513f9cc674775539520667c508cf921522125ad60d75ce98f6907a623da0a`), read with Python's `ast`
module and never run:

- 10 rows: the `words` of every case of `SEED_TEST_CASES`, in English, Japanese, Chinese and
  Spanish. Four cases repeat the words of another with a passphrase, which does not change the
  seed. The passphrases, entropies and BIP-32 seeds of the cases are left out.
- 26 rows: every seed of the set `Test_seeds.mnemonics`, in the order of the file. The file writes
  one of them as a string repeated four times (line 178); the row holds the string that makes.

The `type` column comes from Electrum's `calc_seed_type`, written again from
`electrum/mnemonic.py` at the same commit (`normalize_text`, `is_new_seed`, and `is_old_seed`
with the old list of `electrum/old_mnemonic.py`). It equals the type the test file states for
every row: the `seed_version` of each case of `SEED_TEST_CASES` (standard when it names none),
and the second element of each pair of `Test_seeds.mnemonics`.

## How the tests use them

24 rows are words of the English, Spanish, Japanese or Chinese (simplified) list once
lower-cased, from 2 to 25 words. The tests check that the version they compute apart from the
detector gives each of them its `type`, and that the detector finds exactly the 18 of them that
have 12 or 13 words and a type other than `-`, with that type as their version. The 12 other rows
hold words of Electrum's old list, a misspelt word or strings that are no words, and the detector
finds none of them. The tests also make seeds of every list, length and version from fixed labels
at run time and never store them.

Electrum's `english.txt`, `spanish.txt`, `japanese.txt` and `chinese_simplified.txt`
(`electrum/wordlist` at the same commit) are the BIP-39 lists of `data/bip39`, word for word and
in the same order once in NFKD form. The only combining characters of their words are U+0301,
U+0303, U+3099 and U+309A (Python's `unicodedata.combining`), which the detector drops as
Electrum's `normalize_text` does; joining the words so stripped with a space for English and
Spanish and with nothing for Japanese and Chinese gives the string `normalize_text` gives, for
every seed of `SEED_TEST_CASES` and for 16,000 random seeds of 12 and 13 words.

## Licence

`tests/test_mnemonic.py` is part of Electrum, which is under the MIT licence in
[`LICENSE`](LICENSE), copied unchanged from Electrum's `LICENCE` file at the same commit.
