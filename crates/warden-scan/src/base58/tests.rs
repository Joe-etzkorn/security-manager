//! UT-DET-wif and PT-DET-wif (`THREAT_MODEL.md` T14): every key of the official vectors is found
//! with its format, and every other string of them is not; keys made at test time are found
//! wherever a text puts them, with their exact location; changed characters, other payloads,
//! versions, markers and flags, keys out of range and runs that touch other letters or digits give
//! nothing; prose, code and this repository's documents hold no key; findings never hold a
//! character of a key; and any text gives well-formed findings.

use proptest::prelude::*;

use super::decode::ALPHABET;
use super::testing::{bytes, check_encode, encrypted, extended, key, private, vectors, wif};
use super::*;
use crate::secp256k1::ORDER;

/// Where a key that is the whole of a one-line text is.
fn whole(text: &str) -> Location {
    Location {
        start: 0,
        end: text.len(),
        first: Position { line: 1, column: 1 },
        last: Position {
            line: 1,
            column: text.len(),
        },
    }
}

/// The formats of the keys `text` holds, in order.
fn formats(text: &str) -> Vec<Format> {
    find(text).iter().map(|key| key.format).collect()
}

#[test]
fn every_vector_is_read_as_its_source_says() {
    let mut keys = 0;
    for vector in vectors() {
        let expected = vector.finding.map(|format| Key {
            format,
            location: whole(vector.string),
        });
        assert_eq!(
            find(vector.string),
            Vec::from_iter(expected),
            "{}: {}",
            vector.source,
            vector.string
        );
        keys += usize::from(expected.is_some());
    }
    // As `testdata/base58/README.md` counts them.
    assert_eq!((vectors().len(), keys), (207, 56));
}

#[test]
fn the_encoder_writes_every_key_whose_bytes_the_vectors_give() {
    let mut written = 0;
    for vector in vectors() {
        if let Some(key) = vector.key {
            let Some(Format::Wif {
                version,
                compressed,
            }) = vector.finding
            else {
                panic!("key bytes on a row that is no WIF key: {}", vector.string);
            };
            assert_eq!(wif(version, &key, compressed), vector.string);
            written += 1;
        }
    }
    assert_eq!(written, 24);
}

/// Keys of every format made at test time, each with the format it must be found as.
fn samples() -> Vec<(String, Format)> {
    let mut samples = Vec::new();
    for version in [0x80, 0xef, 0xb0, 0xcc, 0xff] {
        for compressed in [false, true] {
            let key = key(&format!("wif {version} {compressed}"));
            samples.push((
                wif(version, &key, compressed),
                Format::Wif {
                    version,
                    compressed,
                },
            ));
        }
    }
    // The SLIP-132 versions of Bitcoin and Litecoin, and versions that no one registered.
    for version in [
        0x0488_ade4,
        0x049d_7878,
        0x04b2_430c,
        0x0295_b005,
        0x02aa_7a99,
        0x0435_8394,
        0x044a_4e28,
        0x045f_18bc,
        0x0242_85b5,
        0x0257_5048,
        0x019d_9cfe,
        0x0000_0000,
        0x1234_5678,
        0xffff_ffff,
    ] {
        for depth in [0, 3, 255] {
            let key = key(&format!("extended {version} {depth}"));
            samples.push((
                extended(version, depth, &private(&key)),
                Format::Extended { version },
            ));
        }
    }
    for (prefix, flag) in [
        (0x42, 0xc0),
        (0x42, 0xe0),
        (0x43, 0x00),
        (0x43, 0x04),
        (0x43, 0x20),
        (0x43, 0x24),
    ] {
        samples.push((encrypted(prefix, flag), Format::Encrypted));
    }
    samples
}

#[test]
fn keys_have_the_lengths_of_their_formats() {
    for (text, format) in samples() {
        let lengths = match format {
            Format::Wif {
                compressed: false, ..
            } => 51..=51,
            Format::Wif {
                compressed: true, ..
            } => 52..=52,
            Format::Encrypted => 58..=58,
            Format::Extended { .. } => 82..=112,
        };
        assert!(lengths.contains(&text.len()), "{text}");
    }
    // The bounds of a run are the shortest and the longest forms.
    assert_eq!(wif(0x80, &key("shortest"), false).len(), MIN_LEN);
    let longest = extended(0xffff_ffff, 255, &private(&key("longest")));
    assert_eq!(longest.len(), MAX_LEN);
    assert_eq!(formats(&longest).len(), 1);
}

/// Texts around a key, and the line and column of the key's first character in each.
const CONTEXTS: &[(&str, &str, usize, usize)] = &[
    ("", "", 1, 1),
    ("privkey: ", "\n", 1, 10),
    ("\"", "\"", 1, 2),
    ("{\"wif\": \"", "\"}", 1, 10),
    ("https://example.invalid/?key=", "&x=1", 1, 30),
    ("p2wpkh:", "", 1, 8),
    ("(", ")", 1, 2),
    ("- ", ".", 1, 3),
    ("\t", "\t", 1, 2),
    ("_", "_", 1, 2),
    (
        "\u{43a}\u{43b}\u{44e}\u{447} ",
        " \u{43a}\u{43b}\u{44e}\u{447}",
        1,
        6,
    ),
    ("\u{9375}:", "\u{3002}", 1, 3),
    ("\u{e9}", "\u{e9}", 1, 2),
    ("\u{FEFF}", "", 1, 2),
    ("first line\nsecond ", "\nthird", 2, 8),
    ("first line\r\n\r\n", "\r\n", 3, 1),
    ("first line\rsecond ", "\r", 2, 8),
];

#[test]
fn keys_are_found_wherever_a_text_puts_them() {
    for (key, format) in samples() {
        for &(before, after, line, column) in CONTEXTS {
            let text = format!("{before}{key}{after}");
            let start = before.len();
            let expected = Key {
                format,
                location: Location {
                    start,
                    end: start + key.len(),
                    first: Position { line, column },
                    last: Position {
                        line,
                        column: column + key.len() - 1,
                    },
                },
            };
            assert_eq!(find(&text), [expected], "{text:?}");
        }
    }
}

#[test]
fn every_key_of_a_text_is_found_in_order() {
    let samples = samples();
    let expected = samples
        .iter()
        .map(|&(_, format)| format)
        .collect::<Vec<_>>();
    for separator in [" ", "\n", ", ", "\r\n\r\n", "\"\t\""] {
        let text = samples
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>()
            .join(separator);
        let found = find(&text);
        assert_eq!(
            found.iter().map(|key| key.format).collect::<Vec<_>>(),
            expected
        );
        for (key, (sample, _)) in found.iter().zip(&samples) {
            assert_eq!(&text[key.location.start..key.location.end], sample);
        }
    }
}

#[test]
fn a_changed_character_breaks_a_key() {
    for text in [
        wif(0x80, &key("changed"), false),
        wif(0xef, &key("changed"), true),
        extended(0x0488_ade4, 0, &private(&key("changed"))),
        encrypted(0x43, 0x24),
    ] {
        assert_eq!(formats(&text).len(), 1);
        let bytes = text.as_bytes();
        for at in 0..bytes.len() {
            // Every other character of the alphabet in its place.
            for &c in ALPHABET.iter().filter(|&&c| c != bytes[at]) {
                let mut changed = bytes.to_vec();
                changed[at] = c;
                let changed = String::from_utf8(changed).unwrap();
                assert_eq!(find(&changed), [], "{changed}");
            }
            // The character left out, doubled, or swapped with the next one.
            let mut dropped = bytes.to_vec();
            dropped.remove(at);
            let mut doubled = bytes.to_vec();
            doubled.insert(at, bytes[at]);
            let mut swapped = bytes.to_vec();
            if at + 1 < bytes.len() && bytes[at] != bytes[at + 1] {
                swapped.swap(at, at + 1);
            } else {
                swapped.clear();
            }
            for changed in [dropped, doubled, swapped] {
                let changed = String::from_utf8(changed).unwrap();
                assert_eq!(find(&changed), [], "{changed}");
            }
        }
    }
}

#[test]
fn payloads_of_other_lengths_are_not_keys() {
    for len in 0..=90 {
        if [33, 34, 39, 78].contains(&len) {
            continue;
        }
        for first in [0x01, 0x80, 0xff] {
            let mut payload = bytes(&format!("payload {len}"), len);
            if let Some(byte) = payload.first_mut() {
                *byte = first;
            }
            let text = check_encode(&payload);
            assert_eq!(find(&text), [], "{len} bytes: {text}");
        }
    }
}

#[test]
fn a_wif_key_has_a_version_of_0x80_or_more() {
    let key = key("version");
    for version in 0..=u8::MAX {
        for compressed in [false, true] {
            let expected = (version >= 0x80).then_some(Format::Wif {
                version,
                compressed,
            });
            assert_eq!(
                formats(&wif(version, &key, compressed)),
                Vec::from_iter(expected),
                "{version:#04x}"
            );
        }
    }
}

#[test]
fn a_compressed_wif_key_ends_with_0x01() {
    let key = key("compressed");
    for last in 0..=u8::MAX {
        let payload = [&[0x80][..], &key, &[last]].concat();
        let expected = (last == 0x01).then_some(Format::Wif {
            version: 0x80,
            compressed: true,
        });
        assert_eq!(
            formats(&check_encode(&payload)),
            Vec::from_iter(expected),
            "{last:#04x}"
        );
    }
}

#[test]
fn keys_from_1_to_n_minus_1_are_keys_and_others_are_not() {
    // `ORDER` ends with 0x41.
    let with_last = |last| {
        let mut key = ORDER;
        key[31] = last;
        key
    };
    let mut one = [0; 32];
    one[31] = 1;
    let mut below_at_16 = ORDER;
    below_at_16[15] = 0xfd;
    let mut above_at_16 = ORDER;
    above_at_16[16] = 0xbb;
    for (key, valid) in [
        ([0; 32], false),
        (one, true),
        (with_last(0x40), true),
        (ORDER, false),
        (with_last(0x42), false),
        (below_at_16, true),
        (above_at_16, false),
        ([0xff; 32], false),
    ] {
        for compressed in [false, true] {
            assert_eq!(
                formats(&wif(0x80, &key, compressed)).len(),
                usize::from(valid),
                "{key:02x?}"
            );
        }
        assert_eq!(
            formats(&extended(0x0488_ade4, 1, &private(&key))).len(),
            usize::from(valid),
            "{key:02x?}"
        );
    }
}

#[test]
fn an_extended_key_holds_0x00_then_a_key() {
    // A public key holds 0x02 or 0x03 and a coordinate there.
    let key = key("marker");
    for marker in 0..=u8::MAX {
        let mut data = private(&key);
        data[0] = marker;
        let expected = (marker == 0x00).then_some(Format::Extended {
            version: 0x0488_ade4,
        });
        assert_eq!(
            formats(&extended(0x0488_ade4, 2, &data)),
            Vec::from_iter(expected),
            "{marker:#04x}"
        );
    }
}

#[test]
fn an_encrypted_key_has_its_prefix_and_a_flag_bip_38_allows() {
    for first in [0x00, 0x01, 0x02] {
        for prefix in 0x40..=0x45 {
            for flag in 0..=u8::MAX {
                let allowed = first == 0x01
                    && match prefix {
                        0x42 => [0xc0, 0xe0].contains(&flag),
                        0x43 => [0x00, 0x04, 0x20, 0x24].contains(&flag),
                        _ => false,
                    };
                let payload = [&[first, prefix, flag][..], &bytes("encrypted key", 36)].concat();
                assert_eq!(
                    formats(&check_encode(&payload)),
                    Vec::from_iter(allowed.then_some(Format::Encrypted)),
                    "{first:#04x} {prefix:#04x} {flag:#04x}"
                );
            }
        }
    }
}

#[test]
fn a_key_that_touches_a_letter_or_digit_is_not_found() {
    for (key, _) in samples() {
        for touching in ["a", "Z", "0", "9", "l", "x1"] {
            assert_eq!(find(&format!("{touching}{key}")), [], "{touching}{key}");
            assert_eq!(find(&format!("{key}{touching}")), [], "{key}{touching}");
        }
        // Two keys with nothing between them are one run.
        assert_eq!(find(&format!("{key}{key}")), []);
        // A line break or a space splits a key.
        let (head, tail) = key.split_at(20);
        for split in ["\n", "\r\n", " ", "-"] {
            assert_eq!(find(&format!("{head}{split}{tail}")), [], "{split:?}");
        }
    }
}

#[test]
fn texts_without_a_long_run_hold_no_key() {
    for text in [
        String::new(),
        "\n".to_owned(),
        "\r\n\r\n".to_owned(),
        "5".to_owned(),
        "1".repeat(50),
        "1".repeat(51),
        "z".repeat(113),
        "\u{FEFF}".to_owned(),
    ] {
        assert_eq!(find(&text), [], "{text:?}");
    }
}

/// Prose, code, logs and digests with long runs of letters and digits, none of them a key.
const PROSE: &str = "\
Back up the wallet before you update it: open Settings, then Backup, and write the file to a \
drive you keep offline.

fn main() {
    let config = Config::load(\"settings.toml\").unwrap_or_default();
    println!(\"{}\", config.name);
}

2026-12-15 10:42:07 INFO  service started, version 0.1.0, profile windows10
2026-12-15 10:42:09 ERROR could not open file: access denied

sha256  ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  abc.txt
sha512  ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c2\
3a3feebbd454d4423643ce80e2a9ac94fa54ca49f  abc.txt
id: 123e4567-e89b-12d3-a456-426614174000
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ123456789abcdefghijkmnopqrstuvwxyz
Pneumonoultramicroscopicsilicovolcanoconiosis and Supercalifragilisticexpialidocious
";

#[test]
fn prose_code_and_logs_hold_no_key() {
    assert_eq!(find(PROSE), []);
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
    ] {
        assert_eq!(find(text), [], "{name}");
    }
}

#[test]
fn a_finding_holds_no_character_of_the_key() {
    // `Key` holds numbers, positions and names only. Its debug form, with the names taken out,
    // has no ASCII letter left, while every key has some, so no key can be in it.
    let names = [
        "Key",
        "format",
        "Wif",
        "version",
        "compressed",
        "true",
        "false",
        "Extended",
        "Encrypted",
        "location",
        "Location",
        "start",
        "end",
        "first",
        "last",
        "Position",
        "line",
        "column",
    ];
    for (key, _) in samples() {
        assert!(key.chars().any(|c| c.is_ascii_alphabetic()));
        let found = find(&key);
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

/// Checks what every finding in any text must satisfy.
fn assert_well_formed(text: &str, found: &[Key]) {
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
        assert!((MIN_LEN..=MAX_LEN).contains(&run.len()));
        assert!(run.bytes().all(|c| ALPHABET.contains(&c)));
        assert!(!text[..start].ends_with(|c: char| c.is_ascii_alphanumeric()));
        assert!(!text[end..].starts_with(|c: char| c.is_ascii_alphanumeric()));
        assert_eq!(first, position_at(text, start));
        assert_eq!(last, position_at(text, end - 1));
    }
}

/// A key of any format, made from bytes the test chooses, with its format.
fn any_key() -> impl Strategy<Value = (String, Format)> {
    let key = any::<[u8; 32]>().prop_filter("a key from 1 to n - 1", |key| in_range(key));
    prop_oneof![
        (0x80..=u8::MAX, key.clone(), any::<bool>()).prop_map(|(version, key, compressed)| (
            wif(version, &key, compressed),
            Format::Wif {
                version,
                compressed,
            },
        )),
        (any::<u32>(), any::<u8>(), key).prop_map(|(version, depth, key)| (
            extended(version, depth, &private(&key)),
            Format::Extended { version },
        )),
        (
            prop::sample::select(vec![
                (0x42, 0xc0),
                (0x42, 0xe0),
                (0x43, 0x00),
                (0x43, 0x04),
                (0x43, 0x20),
                (0x43, 0x24),
            ]),
            prop::collection::vec(any::<u8>(), 36),
        )
            .prop_map(|((prefix, flag), rest)| (
                check_encode(&[&[0x01, prefix, flag][..], &rest].concat()),
                Format::Encrypted,
            )),
    ]
}

proptest! {
    #[test]
    fn any_text_gives_well_formed_findings(text in "\\PC*") {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn base58_runs_and_separators_give_well_formed_findings(
        text in "[1-9A-HJ-NP-Za-km-z]{40,120}([ \n=:\"][1-9A-HJ-NP-Za-km-z]{40,120}){0,4}",
    ) {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn a_key_in_noise_is_found_once_where_it_is(
        (key, format) in any_key(),
        before in "[ \t\r\n.,:;/=!?%#*(){}\"'\u{e9}\u{3002}-]{0,12}",
        after in "[ \t\r\n.,:;/=!?%#*(){}\"'\u{e9}\u{3002}-]{0,12}",
    ) {
        let text = format!("{before}{key}{after}");
        let start = before.len();
        let end = start + key.len();
        let expected = Key {
            format,
            location: Location {
                start,
                end,
                first: position_at(&text, start),
                last: position_at(&text, end - 1),
            },
        };
        prop_assert_eq!(find(&text), vec![expected]);
    }
}
