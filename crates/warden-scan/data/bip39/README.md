# BIP-39 wordlists

The ten wordlists of BIP-39, in which the recovery-phrase detector (`src/bip39`) looks up words.
The detector compiles them in with `include_str!`.

## Source

The files are copied unchanged from
[bitcoin/bips](https://github.com/bitcoin/bips/tree/c383715916d7c25d3840c9689b9c03eb00cfbfe4/bip-0039) at commit
`c383715916d7c25d3840c9689b9c03eb00cfbfe4`. They are byte for byte the files of
[trezor/python-mnemonic](https://github.com/trezor/python-mnemonic/tree/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/src/mnemonic/wordlist),
the reference implementation, at commit `b57a5ad77a981e743f4167ab2f7927a55c1e82a8`.

| File | SHA-256 |
|---|---|
| `english.txt` | `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` |
| `japanese.txt` | `2eed0aef492291e061633d7ad8117f1a2b03eb80a29d0e4e3117ac2528d05ffd` |
| `korean.txt` | `9e95f86c167de88f450f0aaf89e87f6624a57f973c67b516e338e8e8b8897f60` |
| `spanish.txt` | `46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b` |
| `chinese_simplified.txt` | `5c5942792bd8340cb8b27cd592f1015edf56a8c5b26276ee18a482428e7c5726` |
| `chinese_traditional.txt` | `417b26b3d8500a4ae3d59717d7011952db6fc2fb84b807f3f94ac734e89c1b5f` |
| `french.txt` | `ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59` |
| `italian.txt` | `d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2` |
| `czech.txt` | `7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc` |
| `portuguese.txt` | `2685e9c194c82ae67e10ba59d9ea5345a23dc093e92276fc5361f6667d79cd3f` |

DT-wordlists (`src/bip39/wordlist/tests.rs`) pins these hashes, so a changed file fails the tests.

## Format

Each file holds 2048 distinct words in list order, one per line, with LF line ends and a final
LF. No word has an upper-case letter, and every word is in Unicode NFKD form, which is also its
NFD form. The longest word, in the Korean list, is 33 bytes.

## Licence

BIP-39 falls under the MIT License (the BIP's Copyright section). Its authors are Marek Palatinus,
Pavol Rusnak, Aaron Voisine and Sean Bowe. python-mnemonic distributes the same files under the
MIT licence in [`LICENSE`](LICENSE), which is copied from it unchanged.
