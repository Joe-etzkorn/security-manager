//! UT-CORE-sealed and PT-CORE-sealed (`THREAT_MODEL.md` §4.7, T23): sealed files against tags
//! computed outside Warden, the binding of the tag to the key, the purpose, the user, the
//! generation and the body, the one valid spelling of the seal line, the length limit, the order
//! of the checks, and the refusal of every changed, missing or added byte.

use proptest::prelude::*;

use super::*;
use crate::integrity::KEY_LEN;

/// A body as a configuration file might hold it.
const BODY: &str = "[section]\nname = \"value\"\n";

/// The key of the known-answer vectors: the bytes 0 to 31.
fn known_answer_key() -> IntegrityKey {
    IntegrityKey::from_bytes(&core::array::from_fn(|index| u8::try_from(index).unwrap()))
}

/// A key whose bytes are all `byte`.
fn key(byte: u8) -> IntegrityKey {
    IntegrityKey::from_bytes(&[byte; KEY_LEN])
}

/// The SID of a local user with the relative identifier `rid`.
fn user(rid: u32) -> Sid {
    format!("S-1-5-21-1-2-3-{rid}").parse().unwrap()
}

/// The tag of a sealed file in hexadecimal, from the message layout in the module documentation:
/// the domain, a NUL byte, the label, a NUL byte, the generation as 8 bytes big-endian, the body.
fn documented_tag(key: &IntegrityKey, label: &str, generation: u64, body: &[u8]) -> String {
    let mut message = format!("warden.sealed.file.v1\0{label}\0").into_bytes();
    message.extend_from_slice(&generation.to_be_bytes());
    message.extend_from_slice(body);
    key.tag(&message)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The valid file sealed with `key(7)` for the configuration, generation 42, with [`BODY`], and
/// its tag.
fn valid_file() -> (String, String) {
    let file = seal(&key(7), Purpose::Config, 42, BODY).unwrap();
    let tag = documented_tag(&key(7), "config", 42, BODY.as_bytes());
    (file, tag)
}

/// Opens `file` as the configuration with `key(7)`.
fn open_config(file: &[u8]) -> Result<Opened<'_>, SealError> {
    open(&key(7), Purpose::Config, file)
}

#[test]
fn sealed_files_match_tags_computed_with_python() {
    // `hmac.new(bytes(range(32)), message, hashlib.sha256).hexdigest()` in Python 3, with the
    // message laid out as `documented_tag` does.
    let user = user(1001);
    let cases = [
        (
            Purpose::Config,
            1,
            "50c1919517b6fdbe3e8f252d11dcc9d0ac59da7077ba4a0eb3aa2136e1a00d89",
        ),
        (
            Purpose::Allowlist,
            7,
            "955748330e83e2174b9d5d1f2a656c1de951288da0ac9df6894530e7bbe211eb",
        ),
        (
            Purpose::UserSettings(&user),
            u64::MAX,
            "7e5c4cdf286aff1bb4619a71663fe24996f6c54f96805b4eb017c2a7aac8ad22",
        ),
    ];
    let key = known_answer_key();
    for (purpose, generation, tag) in cases {
        let file = seal(&key, purpose, generation, BODY).unwrap();
        assert_eq!(file, format!("#warden-seal v1 {generation} {tag}\n{BODY}"));
        assert_eq!(
            open(&key, purpose, file.as_bytes()),
            Ok(Opened {
                generation,
                body: BODY,
            })
        );
    }
}

#[test]
fn a_sealed_file_is_its_seal_line_then_its_body() {
    let key = key(7);
    let user = user(1001);
    let cases = [
        (Purpose::Config, "config"),
        (Purpose::Allowlist, "allowlist"),
        (Purpose::UserSettings(&user), "user:S-1-5-21-1-2-3-1001"),
    ];
    for (purpose, label) in cases {
        let file = seal(&key, purpose, 42, BODY).unwrap();
        let tag = documented_tag(&key, label, 42, BODY.as_bytes());
        assert_eq!(file, format!("#warden-seal v1 42 {tag}\n{BODY}"));
    }
}

#[test]
fn an_empty_body_and_the_first_generation_round_trip() {
    let key = key(7);
    let file = seal(&key, Purpose::Allowlist, 0, "").unwrap();
    let tag = documented_tag(&key, "allowlist", 0, b"");
    assert_eq!(file, format!("#warden-seal v1 0 {tag}\n"));
    assert_eq!(
        open(&key, Purpose::Allowlist, file.as_bytes()),
        Ok(Opened {
            generation: 0,
            body: "",
        })
    );
    // The line feed ends the seal line even when no body follows it.
    let unterminated = file.trim_end_matches('\n');
    assert_eq!(
        open(&key, Purpose::Allowlist, unterminated.as_bytes()),
        Err(SealError::MalformedSeal)
    );
}

#[test]
fn a_file_opens_only_with_its_key_its_purpose_and_its_user() {
    let first = user(1001);
    let second = user(1002);
    let purposes = [
        Purpose::Config,
        Purpose::Allowlist,
        Purpose::UserSettings(&first),
        Purpose::UserSettings(&second),
    ];
    for sealed_for in purposes {
        let file = seal(&key(7), sealed_for, 42, BODY).unwrap();
        for opened_as in purposes {
            let expected = if opened_as == sealed_for {
                Ok(Opened {
                    generation: 42,
                    body: BODY,
                })
            } else {
                Err(SealError::Mismatch)
            };
            assert_eq!(open(&key(7), opened_as, file.as_bytes()), expected);
        }
        assert_eq!(
            open(&key(8), sealed_for, file.as_bytes()),
            Err(SealError::Mismatch)
        );
    }
}

#[test]
fn the_generation_is_sealed() {
    let (file, _) = valid_file();
    for generation in ["0", "41", "43", "420", "18446744073709551615"] {
        let changed = file.replacen(" 42 ", &format!(" {generation} "), 1);
        assert_ne!(changed, file);
        assert_eq!(
            open_config(changed.as_bytes()),
            Err(SealError::Mismatch),
            "{generation}"
        );
    }
}

#[test]
fn every_changed_missing_or_added_byte_is_refused() {
    let (file, _) = valid_file();
    let file = file.into_bytes();
    assert!(open_config(&file).is_ok());
    for index in 0..file.len() {
        for flip in 1..=u8::MAX {
            let mut changed = file.clone();
            changed[index] ^= flip;
            assert!(
                open_config(&changed).is_err(),
                "byte {index} changed with {flip:#04x}"
            );
        }
        let mut shorter = file.clone();
        shorter.remove(index);
        assert!(open_config(&shorter).is_err(), "byte {index} removed");
        for added in *b" 0a\n\r" {
            let mut longer = file.clone();
            longer.insert(index, added);
            assert!(
                open_config(&longer).is_err(),
                "byte {added:#04x} added at {index}"
            );
        }
        assert!(open_config(&file[..index]).is_err(), "cut at {index}");
    }
    let mut longer = file.clone();
    longer.push(b'\n');
    assert_eq!(open_config(&longer), Err(SealError::Mismatch));
}

#[test]
fn the_seal_line_has_one_spelling() {
    // Each variant names generation 42 and the right tag, so a lenient reader would open it.
    let (file, tag) = valid_file();
    assert!(file.starts_with(&format!("#warden-seal v1 42 {tag}\n")));
    let upper = tag.to_uppercase();
    assert_ne!(upper, tag);
    let variants = [
        format!("#warden-seal v1 042 {tag}"),
        format!("#warden-seal v1 +42 {tag}"),
        format!("#warden-seal v01 42 {tag}"),
        format!("#warden-seal v+1 42 {tag}"),
        format!("#warden-seal V1 42 {tag}"),
        format!("#warden-seal 1 42 {tag}"),
        format!("#warden-seal v1 42 {upper}"),
        format!("#warden-seal v1 42 0{tag}"),
        format!("#warden-seal  v1 42 {tag}"),
        format!("#warden-seal v1  42 {tag}"),
        format!("#warden-seal v1 42  {tag}"),
        format!("#warden-seal v1 42 {tag} "),
        format!("#warden-seal v1 42\t{tag}"),
        format!("#warden-seal v1 42 {tag}\r"),
    ];
    for variant in variants {
        let changed = format!("{variant}\n{BODY}");
        assert_eq!(
            open_config(changed.as_bytes()),
            Err(SealError::MalformedSeal),
            "{variant:?}"
        );
    }
}

#[test]
fn a_malformed_seal_line_is_refused() {
    let (_, tag) = valid_file();
    let short = &tag[1..];
    let not_hex = format!("g{short}");
    let lines = [
        String::from("#warden-seal"),
        String::from("#warden-seal v1"),
        String::from("#warden-seal v1 42"),
        format!("#warden-seal v1 {tag}"),
        format!("#warden-seal v1 42 {short}"),
        format!("#warden-seal v1 42 {not_hex}"),
        format!("#warden-seal v1 42 {tag} {tag}"),
        format!("#warden-seal v1 4 2 {tag}"),
        format!("#warden-seal v1 -42 {tag}"),
        format!("#warden-seal v1 18446744073709551616 {tag}"),
        format!("#warden-seal v {tag}"),
        format!("#warden-seal vx 42 {tag}"),
        format!("#warden-seal v65536 42 {tag}"),
        format!("#warden-seal v99999999999999999999999 42 {tag}"),
    ];
    for line in lines {
        let file = format!("{line}\n{BODY}");
        assert_eq!(
            open_config(file.as_bytes()),
            Err(SealError::MalformedSeal),
            "{line:?}"
        );
    }
    // The seal line alone, without its line feed.
    let line = format!("#warden-seal v1 42 {tag}");
    assert_eq!(open_config(line.as_bytes()), Err(SealError::MalformedSeal));
}

#[test]
fn another_format_version_is_named_before_the_rest_of_the_line_is_read() {
    let (_, tag) = valid_file();
    let cases = [
        (format!("#warden-seal v0 42 {tag}\n{BODY}"), 0),
        (format!("#warden-seal v2 42 {tag}\n{BODY}"), 2),
        (
            format!("#warden-seal v2 a layout this build does not know\n{BODY}"),
            2,
        ),
        (String::from("#warden-seal v3"), 3),
        (format!("#warden-seal v65535 42 {tag}\n{BODY}"), u16::MAX),
    ];
    for (file, version) in cases {
        assert_eq!(
            open_config(file.as_bytes()),
            Err(SealError::UnsupportedVersion { version }),
            "{file:?}"
        );
    }
}

#[test]
fn a_file_without_a_seal_line_is_not_sealed() {
    let (file, _) = valid_file();
    let files = [
        Vec::new(),
        BODY.as_bytes().to_vec(),
        [b"\xef\xbb\xbf".as_slice(), file.as_bytes()].concat(),
        [b" ".as_slice(), file.as_bytes()].concat(),
        [b"\n".as_slice(), file.as_bytes()].concat(),
        file.replacen("#warden-seal ", "#Warden-seal ", 1)
            .into_bytes(),
        file.replacen("#warden-seal ", "#warden-sealed ", 1)
            .into_bytes(),
        file.replacen("#warden-seal ", "warden-seal ", 1)
            .into_bytes(),
        file.replacen("#warden-seal ", "# warden-seal ", 1)
            .into_bytes(),
        file.replacen("#warden-seal ", "#warden-seal\t", 1)
            .into_bytes(),
    ];
    for changed in files {
        assert_eq!(
            open_config(&changed),
            Err(SealError::NotSealed),
            "{:?}",
            String::from_utf8_lossy(&changed)
        );
    }
}

#[test]
fn the_length_limit_holds_at_its_boundary() {
    let key = key(7);
    let line_len = seal(&key, Purpose::Config, 42, "").unwrap().len();
    let body = "a".repeat(MAX_SEALED_LEN - line_len);
    let file = seal(&key, Purpose::Config, 42, &body).unwrap();
    assert_eq!(file.len(), MAX_SEALED_LEN);
    assert_eq!(
        open(&key, Purpose::Config, file.as_bytes()),
        Ok(Opened {
            generation: 42,
            body: &body,
        })
    );
    assert_eq!(
        seal(&key, Purpose::Config, 42, &format!("{body}a")),
        Err(SealError::TooLarge)
    );
    // A generation with one more digit leaves one byte less for the body.
    assert_eq!(
        seal(&key, Purpose::Config, 420, &body),
        Err(SealError::TooLarge)
    );
    // The length is checked first: before the seal line and before the tag.
    let mut longer = file.into_bytes();
    longer.push(b'a');
    assert_eq!(
        open(&key, Purpose::Config, &longer),
        Err(SealError::TooLarge)
    );
    assert_eq!(
        open(&key, Purpose::Config, &vec![b'x'; MAX_SEALED_LEN + 1]),
        Err(SealError::TooLarge)
    );
}

#[test]
fn a_body_that_is_not_text_is_refused_only_after_its_tag_verifies() {
    // Only a holder of the key can seal such a body, so the tag is made here by hand.
    let body = b"name = \"\xff\xfe\"\n".as_slice();
    let tag = documented_tag(&key(7), "config", 42, body);
    let file = [format!("#warden-seal v1 42 {tag}\n").as_bytes(), body].concat();
    assert_eq!(open_config(&file), Err(SealError::NotText));
    assert_eq!(
        open(&key(8), Purpose::Config, &file),
        Err(SealError::Mismatch)
    );
    assert_eq!(
        open(&key(7), Purpose::Allowlist, &file),
        Err(SealError::Mismatch)
    );
}

#[test]
fn errors_read_plainly_and_hold_nothing_from_the_file() {
    let cases = [
        (
            SealError::TooLarge,
            "a sealed file is at most 1048576 bytes",
        ),
        (
            SealError::NotSealed,
            "the file does not start with a seal line",
        ),
        (SealError::MalformedSeal, "the seal line is malformed"),
        (
            SealError::UnsupportedVersion { version: 2 },
            "seal format version 2 is not supported",
        ),
        (
            SealError::Mismatch,
            "a sealed file failed its integrity check",
        ),
        (SealError::NotText, "a sealed body is not UTF-8 text"),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn debug_shows_the_generation_and_the_length_but_never_the_body() {
    let opened = Opened {
        generation: 42,
        body: BODY,
    };
    let shown = format!("{opened:?}");
    assert_eq!(
        shown,
        format!("Opened {{ generation: 42, body_len: {} }}", BODY.len())
    );
    assert!(!shown.contains("value"));
}

/// What a generated file is sealed for: [`Purpose`] borrows its SID, so the strategy yields this.
#[derive(Clone, Debug)]
enum Kind {
    Config,
    Allowlist,
    User(Sid),
}

impl Kind {
    fn purpose(&self) -> Purpose<'_> {
        match self {
            Self::Config => Purpose::Config,
            Self::Allowlist => Purpose::Allowlist,
            Self::User(sid) => Purpose::UserSettings(sid),
        }
    }
}

/// The configuration, the allowlist, or the settings of a user with any relative identifier.
fn kinds() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::Config),
        Just(Kind::Allowlist),
        any::<u32>().prop_map(|rid| Kind::User(user(rid))),
    ]
}

/// Any text, and text made of the characters a seal line is made of, line breaks and a byte order
/// mark, so that bodies that look like seal lines are tried too.
fn bodies() -> impl Strategy<Value = String> {
    let lookalike = prop::collection::vec(
        prop::sample::select(vec![
            '#', 'w', 's', 'v', '1', '0', 'a', 'f', ' ', '\n', '\r', '\u{feff}', 'é',
        ]),
        0..120,
    )
    .prop_map(String::from_iter);
    prop_oneof![any::<String>(), lookalike]
}

proptest! {
    /// PT-CORE-sealed: any body seals and opens again unchanged, for any purpose and generation.
    #[test]
    fn sealed_files_round_trip(kind in kinds(), generation in any::<u64>(), body in bodies()) {
        let key = key(7);
        let file = seal(&key, kind.purpose(), generation, &body).unwrap();
        let head = format!("#warden-seal v1 {generation} ");
        prop_assert!(file.starts_with(&head));
        prop_assert!(file.ends_with(&body));
        prop_assert_eq!(file.len(), head.len() + 2 * TAG_LEN + 1 + body.len());
        prop_assert_eq!(
            open(&key, kind.purpose(), file.as_bytes()),
            Ok(Opened { generation, body: &body })
        );
    }

    /// PT-CORE-sealed: a file opens only as what it was sealed for.
    #[test]
    fn a_file_opens_only_as_what_it_was_sealed_for(
        sealed_as in kinds(),
        opened_as in kinds(),
        generation in any::<u64>(),
        body in bodies(),
    ) {
        let key = key(7);
        let file = seal(&key, sealed_as.purpose(), generation, &body).unwrap();
        let opened = open(&key, opened_as.purpose(), file.as_bytes());
        if opened_as.purpose() == sealed_as.purpose() {
            prop_assert_eq!(opened, Ok(Opened { generation, body: &body }));
        } else {
            prop_assert_eq!(opened, Err(SealError::Mismatch));
        }
    }

    /// PT-CORE-sealed: a changed byte anywhere in a sealed file is refused.
    #[test]
    fn a_changed_byte_never_opens(
        kind in kinds(),
        generation in any::<u64>(),
        body in bodies(),
        position in any::<prop::sample::Index>(),
        flip in 1_u8..,
    ) {
        let key = key(7);
        let mut file = seal(&key, kind.purpose(), generation, &body).unwrap().into_bytes();
        let index = position.index(file.len());
        file[index] ^= flip;
        prop_assert!(open(&key, kind.purpose(), &file).is_err());
    }

    /// PT-CORE-sealed: arbitrary bytes, with or without the start of a seal line, never open and
    /// never panic.
    #[test]
    fn arbitrary_bytes_never_open(
        kind in kinds(),
        sealed_start in any::<bool>(),
        bytes in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let file = if sealed_start {
            [b"#warden-seal v1 ".as_slice(), &bytes].concat()
        } else {
            bytes
        };
        prop_assert!(open(&key(7), kind.purpose(), &file).is_err());
    }
}
