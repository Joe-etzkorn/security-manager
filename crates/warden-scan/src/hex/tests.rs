//! UT-DET-hex and PT-DET-hex (`THREAT_MODEL.md` T14): keys made at test time are found under
//! every label that names a private key, on their line, under a line above, in lists and in the
//! columns of tables, with their exact location; labels that name something else, labels in other
//! words, placeholders, values out of range and runs of other lengths or that touch other letters
//! or digits give nothing; prose, code and this repository's documents hold no key; findings never
//! hold a character of a key; and any text gives well-formed findings.

use std::collections::HashSet;

use proptest::prelude::*;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::secp256k1::ORDER;

/// `bytes` in lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A key made from `label`: the SHA-256 of a text naming it, in lowercase hexadecimal. A 256-bit
/// hash is a placeholder or out of range with a probability below 10^-11, and the tests that use it
/// would show it.
fn key(label: &str) -> String {
    hex(&Sha256::digest(format!("warden-scan test hex key {label}")))
}

/// An Ethereum-sized address made from `label`: 40 hexadecimal digits, with a letter among them.
fn address(label: &str) -> String {
    let digits = hex(&Sha256::digest(format!("warden-scan test address {label}")))[..40].to_owned();
    assert!(digits.chars().any(|c| c.is_ascii_alphabetic()));
    digits
}

/// `template` with each `@` replaced by the next of `values`.
fn fill(template: &str, values: &[&str]) -> String {
    let mut text = template.to_owned();
    for value in values {
        assert!(text.contains('@'), "{template}");
        text = text.replacen('@', value, 1);
    }
    assert!(!text.contains('@'), "{template}");
    text
}

/// The keys `text` holds, as the text of each.
fn found(text: &str) -> Vec<&str> {
    find(text)
        .iter()
        .map(|key| &text[key.location.start..key.location.end])
        .collect()
}

/// Labels that name a private key, with `@` where the key goes.
const NAMING: &[&str] = &[
    "PRIVATE_KEY=@",
    "export DEPLOYER_PRIVATE_KEY=\"@\"",
    "ETH_PRIVATE_KEY_1=@",
    "PRIVATE_KEYS=@",
    "private_key = \"@\"",
    "\"privateKey\": \"@\",",
    "privateKey: '@'",
    "  private_key: @",
    "<privateKey>@</privateKey>",
    "cast send --private-key @ --rpc-url http://localhost:8545",
    "forge script Deploy --private-key=@",
    "Private key: @",
    "Private Key (hex): @",
    "Private key of account 2: @",
    "PRIVATE_KEY=  @  # deployer",
    "privkey @",
    "PRIV_KEY=@",
    "priv-key: @",
    "secretKey: \"@\"",
    "SECRET_KEY = '@'",
    "signing_key=@",
    "key = SigningKey(@)",
    "const account = privateKeyToAccount(\"@\");",
    "private_key = bytes.fromhex(\"@\")",
    "Secret seed:       @",
    "Secret spend key: @",
    "Private view key: @",
    "| Private key | @ |",
    "Clave privada / private key: @",
    "Cl\u{e9} priv\u{e9}e (private key) : @",
];

/// Labels that name something else, with `@` where the key goes.
const OTHER: &[&str] = &[
    "@",
    "key = \"@\"",
    "publicKey: @",
    "\"pubkey\": \"@\"",
    "public_key=@",
    "Public spend key: @",
    "api key: @",
    "checksum = \"@\"",
    "sha256:@",
    "txid @",
    "Transaction hash: @",
    "Address: @",
    "\"hash\": \"@\"",
    "Private: @",
    "key private: @",
    "monkey: @",
    "seed: @",
    "random seed = @",
    "private key is used to sign the transaction with id @",
    "private_key_hex_string_value: @",
];

/// Labels in other words or languages, which the detector does not read (`THREAT_MODEL.md` G24).
const UNREAD: &[&str] = &[
    "pk=@",
    "sk: @",
    "ACCOUNT_PKEY = \"@\"",
    "accounts: [\"@\"]",
    "acct = Account.from_key(\"@\")",
    "const wallet = new ethers.Wallet(\"@\");",
    "clave privada: @",
    concat!(
        "\u{43f}\u{440}\u{438}\u{432}\u{430}\u{442}\u{43d}\u{44b}\u{439} ",
        "\u{43a}\u{43b}\u{44e}\u{447}: @",
    ),
    "\u{79d8}\u{5bc6}\u{9375}: @",
];

/// A key as each form writes it: lowercase, after `0x`, uppercase after `0X`, and in mixed case.
fn forms(key: &str) -> [String; 4] {
    let mixed: String = key
        .chars()
        .enumerate()
        .map(|(index, c)| {
            if index % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    [
        key.to_owned(),
        format!("0x{key}"),
        format!("0X{}", key.to_ascii_uppercase()),
        mixed,
    ]
}

#[test]
fn every_label_that_names_a_private_key_marks_a_key() {
    for (index, template) in NAMING.iter().enumerate() {
        for form in forms(&key(&format!("naming {index}"))) {
            let text = fill(template, &[&form]);
            assert_eq!(found(&text), [form.as_str()], "{text}");
        }
    }
}

#[test]
fn labels_that_name_something_else_mark_nothing() {
    for (index, template) in OTHER.iter().enumerate() {
        for form in forms(&key(&format!("other {index}"))) {
            let text = fill(template, &[&form]);
            assert_eq!(found(&text), [""; 0], "{text}");
        }
    }
}

#[test]
fn labels_in_other_words_or_languages_are_not_read() {
    for (index, template) in UNREAD.iter().enumerate() {
        let text = fill(template, &[&key(&format!("unread {index}"))]);
        assert_eq!(found(&text), [""; 0], "{text}");
    }
}

#[test]
fn twelve_letters_may_follow_the_noun_and_thirteen_may_not() {
    let key = key("after the noun");
    for (letters, labeled) in [(11, true), (12, true), (13, false)] {
        // Letters that hold no noun, split by a digit and a space as a label may be.
        let after: String = "abcdefghijklm".chars().take(letters).collect();
        let (head, tail) = after.split_at(5);
        for text in [
            format!("private key {head}2 {tail}: {key}"),
            format!("Secret seed {head}_{tail}: {key}"),
        ] {
            assert_eq!(found(&text).len(), usize::from(labeled), "{text}");
        }
    }
}

#[test]
fn the_last_noun_of_a_label_decides() {
    let key = key("last noun");
    for (label, labeled) in [
        ("public key or private key", true),
        ("private key or public key", false),
        ("private seed, not the key", false),
        ("private key, not the seed", false),
        ("the seed is a private seed", true),
        ("private keykey", false),
        ("privatekey", true),
        ("PRIVATEKEY", true),
        ("SecretKey", true),
        ("signingkey", true),
        ("privkey", true),
        ("privseed", true),
        ("privateviewkey", true),
        ("secretspendseed", true),
        ("publicspendkey", false),
        ("signingviewkey", false),
        ("prvkey", false),
        ("privatkey", false),
    ] {
        let text = format!("{label}: {key}");
        assert_eq!(found(&text).len(), usize::from(labeled), "{text}");
    }
}

#[test]
fn a_hash_labeled_as_a_private_keys_is_reported() {
    // A false-positive risk the design accepts (`THREAT_MODEL.md` §15.2): the label ends with a
    // name, a noun and few letters, as the label of a key does.
    let text = format!("privateKeyHash: 0x{}", key("hash of a key"));
    assert_eq!(found(&text).len(), 1);
}

#[test]
fn a_label_on_a_line_above_marks_the_key_under_it() {
    let key = key("line above");
    for (template, labeled) in [
        ("Private key:\n@", true),
        ("Private key:\r\n\r\n  @", true),
        ("Private key:\r@", true),
        ("## Private key\n\n`@`", true),
        ("private key\n-----------\n@", true),
        ("Private key:\n12345\n@ (main account)", true),
        ("Private key:\nnote\n@", false),
        ("Public key:\n@", false),
        ("Private key:\n\u{3b1}\n@", false),
        ("Private key (hex, without 0x):\n@", true),
    ] {
        let text = fill(template, &[&key]);
        assert_eq!(found(&text).len(), usize::from(labeled), "{text:?}");
    }
}

#[test]
fn keys_with_no_letter_between_share_a_label() {
    let [a, b, c] = ["share a", "share b", "share c"].map(key);
    let zero = "0".repeat(64);
    for (template, keys, expected) in [
        ("PRIVATE_KEYS=@,@,@", [&a, &b, &c], vec![&a, &b, &c]),
        ("Private keys:\n@\n@\n@", [&a, &b, &c], vec![&a, &b, &c]),
        (
            "Private keys:\n1. @\n2. @\n3. @",
            [&a, &b, &c],
            vec![&a, &b, &c],
        ),
        ("Private key: @\n@\n\n@", [&a, &b, &c], vec![&a, &b, &c]),
        ("Private key: 0x@, 0x@ 0x@", [&zero, &b, &c], vec![&b, &c]),
        ("Public keys:\n@\n@\n@", [&a, &b, &c], vec![]),
        ("@ @ @", [&a, &b, &c], vec![]),
        ("Private key: @ (old)\n@ @", [&a, &b, &c], vec![&a]),
        ("Private key: @\nPublic key: @ @", [&a, &b, &c], vec![&a]),
        (
            "Public key: @\nPrivate key: @ @",
            [&a, &b, &c],
            vec![&b, &c],
        ),
        (
            "{\"privateKey\":\"@\",\"publicKey\":\"@\",\"seed\":\"@\"}",
            [&a, &b, &c],
            vec![&a],
        ),
        (
            "{\"publicKey\":\"@\",\"privateKey\":\"@\",\"chainCode\":\"@\"}",
            [&a, &b, &c],
            vec![&b],
        ),
    ] {
        let text = fill(template, &keys.map(String::as_str));
        let found: Vec<&str> = found(&text)
            .into_iter()
            .map(|key| key.trim_start_matches("0x"))
            .collect();
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn a_table_labels_the_keys_of_its_columns() {
    let [a, b, c, d] = ["table a", "table b", "table c", "table d"].map(key);
    let [one, two] = ["one", "two"].map(address);
    for (template, values, expected) in [
        (
            "address,privateKey\n0x@,0x@\n0x@,0x@\n",
            vec![&one, &a, &two, &b],
            vec![&a, &b],
        ),
        (
            "privateKey,publicKey\n@,@\n@,@",
            vec![&a, &b, &c, &d],
            vec![&a, &c],
        ),
        ("publicKey,privateKey\n@,@", vec![&a, &b], vec![&b]),
        (
            "name\tprivate_key\talias\nalice\t@\tmain\nbob\t@\tcold",
            vec![&a, &b],
            vec![&a, &b],
        ),
        ("Address;Private key\n@;@", vec![&one, &a], vec![&a]),
        (
            "| Address | Private key |\n|---|---|\n| @ | `@` |\n| @ | `@` |",
            vec![&one, &a, &two, &b],
            vec![&a, &b],
        ),
        (
            "Private key, then the address\n@, @",
            vec![&a, &one],
            vec![&a],
        ),
        // A row with another number of fields ends the table.
        ("address,privateKey\n@,@,@", vec![&one, &a, &b], vec![]),
        (
            "address,privateKey\n@,@\n@,@,@\n@,@",
            vec![&one, &a, &two, &b, &c, &one, &d],
            vec![&a],
        ),
        (
            "| Address | Private key |\n|---|---|---|\n| @ | `@` |",
            vec![&one, &a],
            vec![],
        ),
        (
            "address,privateKey\n@,@\nnote: @",
            vec![&one, &a, &b],
            vec![&a],
        ),
        ("privateKey,@\n@,@", vec![&a, &one, &b], vec![&a]),
        ("name,value\nprivate_key,@", vec![&a], vec![&a]),
        ("name,value\n@,@", vec![&a, &b], vec![]),
        ("address,owner\n@,@", vec![&one, &a], vec![]),
    ] {
        let values: Vec<&str> = values.iter().map(|value| value.as_str()).collect();
        let text = fill(template, &values);
        let found: Vec<&str> = found(&text)
            .into_iter()
            .map(|key| key.trim_start_matches("0x"))
            .collect();
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn a_key_has_64_digits() {
    let digits = format!("{}{}", key("long a"), key("long b"));
    for len in [0, 1, 32, 62, 63, 65, 66, 128] {
        for prefix in ["", "0x", "0X"] {
            let text = format!("PRIVATE_KEY={prefix}{}", &digits[..len]);
            assert_eq!(found(&text), [""; 0], "{text}");
        }
    }
    let text = format!("PRIVATE_KEY=0x{}", &digits[..64]);
    assert_eq!(found(&text), [&text[12..]]);
}

#[test]
fn a_key_that_touches_a_letter_or_digit_is_not_found() {
    let key = key("touch");
    for text in [
        format!("PRIVATE_KEY=g{key}"),
        format!("PRIVATE_KEY={key}g"),
        format!("PRIVATE_KEY=0{key}"),
        format!("PRIVATE_KEY={key}0"),
        format!("PRIVATE_KEY=x{key}"),
        format!("PRIVATE_KEY=00x{key}"),
        format!("PRIVATE_KEY=0x0x{key}"),
        format!("PRIVATE_KEY=1x{key}"),
    ] {
        assert_eq!(found(&text), [""; 0], "{text}");
    }
    for text in [
        format!("PRIVATE_KEY=_{key}_"),
        format!("PRIVATE_KEY=\u{e9}{key}\u{e9}"),
        format!("PRIVATE_KEY=\u{2003}{key}\u{3002}"),
    ] {
        assert_eq!(found(&text), [key.as_str()], "{text}");
    }
}

#[test]
fn a_run_with_another_letter_is_not_a_candidate() {
    let key = key("other letter");
    for (index, letter) in "gGxXzZ".chars().enumerate() {
        let mut text: Vec<char> = format!("PRIVATE_KEY={key}").chars().collect();
        text[12 + index * 9] = letter;
        let text: String = text.into_iter().collect();
        assert_eq!(found(&text), [""; 0], "{text}");
    }
}

#[test]
fn placeholders_are_not_keys() {
    for digits in [
        "1".repeat(64),
        "f".repeat(64),
        "deadbeef".repeat(8),
        "DeadBeef".repeat(8),
        "0123456789abcdef".repeat(4),
        "abcdef0123456789".repeat(4),
        format!("{}{}", "1234567890".repeat(6), "1234"),
        format!("{}1", "0".repeat(63)),
        format!("{}dEaD", "0".repeat(60)),
    ] {
        for form in [digits.clone(), format!("0x{digits}")] {
            let text = format!("PRIVATE_KEY={form}");
            assert_eq!(found(&text), [""; 0], "{text}");
        }
    }
}

/// 64 digits that take the first `values` hexadecimal digits and no other: each of them once, then
/// the digits of `key(label)` mapped onto them.
fn with_values(label: &str, values: usize) -> String {
    let alphabet = &b"0123456789abcdef"[..values];
    let digits = key(label);
    let mapped = digits
        .bytes()
        .map(|digit| alphabet[usize::from(value(digit)) % values]);
    alphabet
        .iter()
        .copied()
        .chain(mapped)
        .take(64)
        .map(char::from)
        .collect()
}

#[test]
fn ten_values_are_enough_and_nine_are_not() {
    for (values, labeled) in [(9, false), (10, true), (11, true), (16, true)] {
        let digits = with_values("values", values);
        assert_eq!(digits.chars().collect::<HashSet<_>>().len(), values);
        let text = format!("PRIVATE_KEY={digits}");
        assert_eq!(found(&text).len(), usize::from(labeled), "{text}");
    }
}

#[test]
fn a_pattern_of_32_digits_or_fewer_repeated_is_a_placeholder() {
    let tail = key("pattern");
    for period in 10..=40 {
        // At least 10 values in each pattern, so only the repetition can make it a placeholder.
        let pattern = format!(
            "{}{}",
            &"0123456789abcdef"[..period.min(16)],
            &tail[..period.saturating_sub(16)]
        );
        assert_eq!(pattern.len(), period);
        let digits: String = pattern.chars().cycle().take(64).collect();
        let text = format!("PRIVATE_KEY={digits}");
        assert_eq!(found(&text).len(), usize::from(period > 32), "{text}");
    }
    // Letter case does not hide a repetition.
    let pattern = format!("0123456789abcdef{}", &tail[..16]);
    let text = format!("PRIVATE_KEY={pattern}{}", pattern.to_ascii_uppercase());
    assert_eq!(found(&text), [""; 0], "{text}");
}

#[test]
fn values_from_1_to_n_minus_1_are_keys_and_others_are_not() {
    // `ORDER` ends with 0x41, and its bytes 15 and 16 are 0xfe and 0xba.
    let with = |index: usize, value: u8| {
        let mut key = ORDER;
        key[index] = value;
        hex(&key)
    };
    let mut leading_zeros = Sha256::digest("warden-scan test hex key leading zeros");
    leading_zeros[..8].fill(0);
    for (digits, valid) in [
        (with(31, 0x40), true),
        (hex(&ORDER), false),
        (with(31, 0x42), false),
        (with(15, 0xfd), true),
        (with(16, 0xbb), false),
        (hex(&leading_zeros), true),
    ] {
        assert!(varied(digits.as_bytes()), "{digits}");
        let text = format!("PRIVATE_KEY=0x{digits}");
        assert_eq!(found(&text).len(), usize::from(valid), "{text}");
    }
}

#[test]
fn every_hexadecimal_digit_has_its_value() {
    for (expected, digit) in (0..).zip("0123456789abcdef".bytes()) {
        assert_eq!(value(digit), expected);
        assert_eq!(value(digit.to_ascii_uppercase()), expected);
    }
}

/// Places a text may put a labeled key, with the line and column of the key.
const CONTEXTS: &[(&str, &str, usize, usize)] = &[
    ("PRIVATE_KEY=", "", 1, 13),
    ("PRIVATE_KEY=\"", "\"\n", 1, 14),
    ("x\nPRIVATE_KEY=", "\r\n", 2, 13),
    ("x\r\nPRIVATE_KEY=", "", 2, 13),
    ("x\rPRIVATE_KEY=", "", 2, 13),
    ("\u{e9}\u{3002} private key: ", " \u{e9}", 1, 17),
    ("Private key:\n", "", 2, 1),
    ("Private key:\r\n\r\n\t", "\n", 3, 2),
    ("\u{feff}Private key:\r", "", 2, 1),
    ("a\nb\nc\n\u{1f511} private key ", ".", 4, 15),
];

#[test]
fn keys_are_found_wherever_a_text_puts_them() {
    let key = key("context");
    for (before, after, line, column) in CONTEXTS {
        for form in [key.clone(), format!("0x{key}")] {
            let text = format!("{before}{form}{after}");
            let start = before.len();
            let end = start + form.len();
            let expected = Key {
                location: Location {
                    start,
                    end,
                    first: Position {
                        line: *line,
                        column: *column,
                    },
                    last: Position {
                        line: *line,
                        column: column + form.len() - 1,
                    },
                },
            };
            assert_eq!(find(&text), [expected], "{text:?}");
        }
    }
}

/// Prose, code, logs and digests with runs of 64 hexadecimal digits, none of them a key. The
/// digests are the SHA-256 of the empty string and of `abc`, public test vectors.
const PROSE: &str = "\
Back up your private key before you update the wallet, and never paste it into a web page.

Deposit tx 0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.
commit 0123456789abcdef0123456789abcdef01234567 (HEAD -> dev, origin/dev)
image: example.com/warden@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
checksum = \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"
https://etherscan.io/tx/0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
{\"publicKey\": \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"}
sha256  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  warden-setup.msi
The private key stays on the device; the server stores only the public key:
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
| File | SHA-256 |
|---|---|
| vectors.tsv | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 |
PRIVATE_KEY=
PRIVATE_KEY=your-private-key-here
PRIVATE_KEY=0x0000000000000000000000000000000000000000000000000000000000000000
";

#[test]
fn prose_code_and_logs_hold_no_key() {
    assert_eq!(found(PROSE), [""; 0]);
}

#[test]
fn the_repository_documents_and_lock_file_hold_no_key() {
    for (name, text) in [
        (
            "THREAT_MODEL.md",
            include_str!("../../../../THREAT_MODEL.md"),
        ),
        ("CLAUDE.md", include_str!("../../../../CLAUDE.md")),
        ("Cargo.lock", include_str!("../../../../Cargo.lock")),
        (
            "testdata/bip39/vectors.tsv",
            include_str!("../../testdata/bip39/vectors.tsv"),
        ),
        (
            "testdata/base58/vectors.tsv",
            include_str!("../../testdata/base58/vectors.tsv"),
        ),
    ] {
        assert_eq!(found(text), [""; 0], "{name}");
    }
}

#[test]
fn a_finding_holds_no_character_of_the_key() {
    // `Key` holds numbers and names only. Its debug form, with the names taken out, has no ASCII
    // letter left, while every key here has some, so no key can be in it.
    let names = [
        "Key", "location", "Location", "start", "end", "first", "last", "Position", "line",
        "column",
    ];
    for (index, template) in NAMING.iter().enumerate() {
        let key = key(&format!("debug {index}"));
        assert!(key.chars().any(|c| c.is_ascii_alphabetic()));
        let found = find(&fill(template, &[&key]));
        assert_eq!(found.len(), 1);
        let mut debug = format!("{found:?}");
        for name in names {
            debug = debug.replace(name, "");
        }
        assert!(!debug.chars().any(|c| c.is_ascii_alphabetic()), "{debug}");
    }
}

/// The position of the character at byte `offset` of `text`, by the lines of `text`.
fn position_at(text: &str, offset: usize) -> Position {
    let line = lines(text)
        .find(|line| line.start <= offset && offset < line.start + line.text.len())
        .unwrap();
    Position {
        line: line.number,
        column: line.text[..offset - line.start].chars().count() + 1,
    }
}

/// The hexadecimal digits of n, the order of the secp256k1 group, in lowercase.
fn order_digits() -> String {
    hex(&ORDER)
}

/// Checks what every finding in any text must satisfy, with checks written apart from the
/// detector's.
fn assert_well_formed(text: &str, found: &[Key]) {
    let order = order_digits();
    let mut previous_end = 0;
    for key in found {
        let Location {
            start,
            end,
            first,
            last,
        } = key.location;
        assert!(previous_end <= start && start < end && end <= text.len());
        previous_end = end;
        let run = &text[start..end];
        let digits = run
            .strip_prefix("0x")
            .or_else(|| run.strip_prefix("0X"))
            .unwrap_or(run)
            .to_ascii_lowercase();
        assert_eq!(digits.len(), 64);
        assert!(digits.bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(digits.chars().collect::<HashSet<_>>().len() >= 10);
        assert!(digits.as_str() < order.as_str() && digits != "0".repeat(64));
        assert!(!text[..start].ends_with(|c: char| c.is_ascii_alphanumeric()));
        assert!(!text[end..].starts_with(|c: char| c.is_ascii_alphanumeric()));
        assert_eq!(first, position_at(text, start));
        assert_eq!(last, position_at(text, end - 1));
    }
}

/// A key the detector reports, made from bytes the test chooses, in lowercase hexadecimal.
fn any_key() -> impl Strategy<Value = String> {
    any::<[u8; 32]>().prop_map(|bytes| hex(&bytes)).prop_filter(
        "a key that is no placeholder, from 1 to n - 1",
        |digits| {
            let order = order_digits();
            digits.chars().collect::<HashSet<_>>().len() >= 10
                && (1..=32).all(|period| digits[period..] != digits[..64 - period])
                && digits.as_str() < order.as_str()
        },
    )
}

proptest! {
    #[test]
    fn any_text_gives_well_formed_findings(text in "\\PC*") {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn hexadecimal_runs_labels_and_separators_give_well_formed_findings(
        text in concat!(
            "((private[ _]?key|PRIVATE_KEYS?|public key|seed|[a-z]{1,8})[:= \"]{0,3}",
            "|[ \n,;|\t]{1,3}|0x|[0-9a-fA-F]{60,68}){1,12}",
        ),
    ) {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn a_labeled_key_in_noise_is_found_once_where_it_is(
        key in any_key(),
        prefix in "\\PC{0,40}\n",
        label in prop::sample::select(NAMING),
        upper in any::<bool>(),
        after in "[ \t\r\n.,:;/=!?%#*(){}\"'\u{e9}\u{3002}-]{0,12}",
    ) {
        let key = if upper { key.to_ascii_uppercase() } else { key };
        let labeled = fill(label, &[&key]);
        let offset = labeled.find(&key).unwrap();
        let text = format!("{prefix}{}{after}", &labeled[..offset + key.len()]);
        let start = prefix.len() + offset;
        let end = start + key.len();
        let expected = Key {
            location: Location {
                start,
                end,
                first: position_at(&text, start),
                last: position_at(&text, end - 1),
            },
        };
        prop_assert_eq!(find(&text), vec![expected]);
    }

    #[test]
    fn a_key_with_no_letter_before_it_has_no_label(
        key in any_key(),
        before in "[ \t\r\n.,:;/=!?%#*(){}\"'0-9-]{0,40}",
        after in "\\PC{0,40}",
    ) {
        let text = format!("{before}{key} {after}");
        prop_assert_eq!(find(&text), vec![]);
    }
}
