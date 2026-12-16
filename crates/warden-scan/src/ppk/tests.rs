//! UT-DET-ppk and PT-DET-ppk (`THREAT_MODEL.md` T13): key files made at test time in both versions,
//! with and without encryption and for every algorithm, are found with their version and
//! encryption, in files, whose backslashes are their own, and in strings that escape their line
//! breaks, with their exact location; their lines are read as PuTTY reads them, and a line out of
//! place, a count, a line of base64, a parameter or a MAC that PuTTY would refuse, a public key
//! that names another algorithm or an empty private part give nothing; prose, code and this
//! repository hold no key file; findings never hold a character of a key; and any text gives
//! well-formed findings.

use proptest::prelude::*;
use proptest::sample::Index;

use super::testing::{ALGORITHMS, Made, hex};
use super::*;
use crate::location::Position;
use crate::testing::{filler, position_at, ssh_string};

/// The key files `text` holds, as (version, encrypted, text of the file).
fn found(text: &str) -> Vec<(Version, bool, &str)> {
    find(text)
        .iter()
        .map(|key| {
            (
                key.version,
                key.encrypted,
                &text[key.location.start..key.location.end],
            )
        })
        .collect()
}

/// What a text holding `made`'s file once, as `file`, must give.
fn expected<'t>(made: &Made, file: &'t str) -> Vec<(Version, bool, &'t str)> {
    vec![(made.version, made.encrypted, file)]
}

/// Whether `text`, a key file of `made`'s version and encryption with nothing around it, is found
/// whole. A key file found in part fails the test.
fn whole(made: &Made, text: &str) -> bool {
    let keys = found(text);
    assert!(keys.is_empty() || keys == expected(made, text), "{keys:?}");
    !keys.is_empty()
}

/// Whether `made`'s file, its lines ended by line feeds, is found whole.
fn is_found(made: &Made) -> bool {
    whole(made, &made.text("\n"))
}

/// Every version, encryption and algorithm, made from `label`.
fn every(label: &str) -> Vec<Made> {
    let mut made = Vec::new();
    for version in [Version::Two, Version::Three] {
        for encrypted in [false, true] {
            for algorithm in ALGORITHMS {
                made.push(Made::new(version, encrypted, algorithm, label));
            }
        }
    }
    made
}

#[test]
fn every_version_encryption_and_algorithm_is_found() {
    for made in every("every") {
        let file = made.text("\n");
        let text = format!("{file}\n");
        assert_eq!(found(&text), expected(&made, &file), "{}", made.lines[0]);
    }
}

/// How a file or a string holds a key file: its name, what it puts for each line break, and the
/// character it escapes, with its escape.
type Holder = (&'static str, &'static str, Option<(char, &'static str)>);

/// The holders of key files.
const HOLDERS: &[Holder] = &[
    ("file", "\n", None),
    ("Windows file", "\r\n", None),
    ("old Mac file", "\r", None),
    ("JSON string", "\\n", None),
    ("JSON string from Windows", "\\r\\n", None),
    ("JSON in a JSON string", "\\\\n", None),
    ("PHP JSON string", "\\n", Some(('/', "\\/"))),
    (".NET JSON string", "\\n", Some(('+', "\\u002B"))),
    ("YAML block", "\n    ", None),
    ("tabbed", "\n\t", None),
];

/// `file`, written with line feeds, as `holder` holds it.
fn held(file: &str, (_, newline, escaped): Holder) -> String {
    let file = file.replace('\n', newline);
    match escaped {
        Some((character, escape)) => file.replace(character, escape),
        None => file,
    }
}

/// Text around a held key file, with `@` where it goes.
const AROUND: &[&str] = &[
    "@",
    "@\n",
    "PPK=\"@\"\n",
    "{\"name\": \"server\", \"ppk\": \"@\\n\", \"port\": 22}",
    "key: |\n    @\n",
    "```\n@\n```\n",
    "<Key>@</Key>",
    "-- see below --\n@\n-- end --",
    "é日本\n\t@ trailing text",
];

#[test]
fn key_files_are_found_wherever_files_and_strings_hold_them() {
    let made = [
        Made::new(Version::Three, false, ALGORITHMS[0], "holders"),
        Made::new(Version::Two, true, ALGORITHMS[2], "holders"),
        Made::new(Version::Three, true, ALGORITHMS[5], "holders"),
    ];
    for made in made {
        let text = made.text("\n");
        assert!(
            text.contains('+') && text.contains('/'),
            "{}",
            made.lines[0]
        );
        for &holder in HOLDERS {
            let file = held(&text, holder);
            for around in AROUND {
                let text = around.replacen('@', &file, 1);
                assert_eq!(
                    found(&text),
                    expected(&made, &file),
                    "{} in a {} around {around:?}",
                    made.lines[0],
                    holder.0
                );
            }
        }
    }
}

#[test]
fn a_string_is_read_with_its_escapes_from_the_first_line_break() {
    let made = Made::new(Version::Three, true, ALGORITHMS[0], "string");
    let index = made.line("Comment");
    let comment = "Comment: Jo\\\"s key in C:\\\\Users\\\\jo\\\\.ssh";
    let changed = made.replaced(index, comment);
    for first in [
        "PuTTY-User-Key-File-3: ssh-ed25519 ",
        "PuTTY-User-Key-File-3: ssh-ed25519\\t",
    ] {
        let file = changed.replaced(0, first).text("\\n");
        let text = format!("{{\"ppk\": \"{file}\"}}");
        assert_eq!(found(&text), expected(&made, &file), "{first:?}");
    }
    // The first line is read as it is, up to its break: PuTTY takes no tab there.
    let rest = changed.lines[1..].join("\\n").replace(": ", ":\\t");
    let tabbed = format!("{}\\n{rest}", changed.lines[0]);
    assert_eq!(found(&tabbed), expected(&made, &tabbed));
}

#[test]
fn files_past_the_limits_are_not_found() {
    let made = Made::new(Version::Three, false, ALGORITHMS[0], "limits");
    for joined in [made.text(" "), made.text("")] {
        assert_eq!(found(&joined), [], "{joined}");
    }
    let prefixed: Vec<String> = made.lines.iter().map(|line| format!("# {line}")).collect();
    assert_eq!(found(&prefixed.join("\n")), []);
    let index = made.line("Comment");
    let path = made.replaced(index, "Comment: C:\\\\new").text("\\n");
    assert_eq!(found(&path), []);
    let first = made.replaced(0, "PuTTY-User-Key-File-1: ssh-ed25519");
    assert_eq!(found(&first.text("\n")), []);
}

#[test]
fn the_location_spans_the_file_from_its_first_letter_to_the_last_digit_of_its_mac() {
    let made = Made::new(Version::Three, false, ALGORITHMS[0], "location");
    let file = made.text("\r\n");
    let before = "é\r\nkey:\t";
    let text = format!("{before}{file}\r\nafter");
    let keys = find(&text);
    assert_eq!(keys.len(), 1);
    let location = keys[0].location;
    assert_eq!(location.start, before.len());
    assert_eq!(location.end, before.len() + file.len());
    assert_eq!(location.first, Position { line: 2, column: 6 });
    assert_eq!(
        location.last,
        Position {
            line: 1 + made.lines.len(),
            column: "Private-MAC: ".len() + 64
        }
    );
}

#[test]
fn a_line_break_takes_one_more_line_feed_or_carriage_return() {
    let made = Made::new(Version::Three, true, ALGORITHMS[2], "breaks");
    for newline in ["\n\n", "\r\n", "\n\r", "\r\r"] {
        let file = made.text(newline);
        assert!(whole(&made, &file), "{newline:?}");
    }
    for newline in ["\n\n\n", "\r\n\r\n", "\n \n"] {
        assert!(!whole(&made, &made.text(newline)), "{newline:?}");
    }
}

#[test]
fn lines_may_be_indented_and_end_with_spaces_or_tabs() {
    let made = Made::new(Version::Three, true, ALGORITHMS[5], "blanks");
    let indented: Vec<String> = made
        .lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            if index == 0 {
                line.clone()
            } else {
                format!(" \t {line}")
            }
        })
        .collect();
    assert!(whole(&made, &indented.join("\n")));
    let trailing: Vec<String> = made.lines.iter().map(|line| format!("{line} \t")).collect();
    let text = trailing.join("\n");
    assert_eq!(found(&text), expected(&made, &text[..text.len() - 2]));
}

#[test]
fn headers_come_in_their_order_with_their_names() {
    let made = Made::new(Version::Three, true, ALGORITHMS[0], "headers");
    assert!(is_found(&made));
    for (from, to) in [
        ("Encryption:", "Encription:"),
        ("Encryption:", "encryption:"),
        ("Comment:", "Comments:"),
        ("Comment: headers", "Comment headers"),
        ("Public-Lines:", "Public-lines:"),
        ("Key-Derivation:", "Key-Derivations:"),
        ("Argon2-Memory:", "Argon2-memory:"),
        ("Argon2-Passes:", "Argon2-Pass:"),
        ("Argon2-Parallelism:", "Argon2-Threads:"),
        ("Argon2-Salt:", "Argon2-Pepper:"),
        ("Private-Lines:", "Private-Line:"),
        ("Private-MAC:", "Private-Mac:"),
    ] {
        let text = made.text("\n").replacen(from, to, 1);
        assert!(!whole(&made, &text), "{to}");
    }
    for (first, second) in [
        (1, 2),
        (made.line("Argon2-Memory"), made.line("Argon2-Passes")),
        (made.line("Argon2-Salt"), made.line("Private-Lines")),
    ] {
        let mut swapped = made.clone();
        swapped.lines.swap(first, second);
        assert!(!is_found(&swapped), "{first} and {second}");
    }
    for (from, to) in [
        ("PuTTY-User-Key-File-3: ", "PuTTY-User-Key-File-3:"),
        ("Encryption: ", "Encryption:"),
        ("Comment: ", "Comment:  \t"),
        ("Public-Lines: ", "Public-Lines:\t"),
        ("Private-MAC: ", "Private-MAC:"),
    ] {
        let text = made.text("\n").replacen(from, to, 1);
        assert!(whole(&made, &text), "{to:?}");
    }
}

#[test]
fn the_first_line_names_version_2_or_3_and_an_algorithm() {
    let made = Made::new(Version::Three, false, ALGORITHMS[0], "first");
    assert!(is_found(&made));
    for first in [
        "PuTTY-User-Key-File-1: ssh-ed25519",
        "PuTTY-User-Key-File-2: ssh-ed25519",
        "PuTTY-User-Key-File-4: ssh-ed25519",
        "PuTTY-User-Key-File-: ssh-ed25519",
        "PuTTY-User-Key-File-33: ssh-ed25519",
        "PuTTY-User-Key-File-3 ssh-ed25519",
        "PuTTY-User-Key-File-3: SSH-ED25519",
        "PuTTY-User-Key-File-3: ssh_ed25519",
        "PuTTY-User-Key-File-3: ",
        "PuTTY-User-Key-File-3: ssh-ed25519 key",
        "puTTY-User-Key-File-3: ssh-ed25519",
    ] {
        assert!(!is_found(&made.replaced(0, first)), "{first}");
    }
}

#[test]
fn the_public_key_names_the_algorithm_of_the_first_line() {
    let longest = format!("a{}", "-".repeat(63));
    for name in [
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "sk-ssh-ed25519@openssh.com",
        longest.as_str(),
    ] {
        let made = Made::new(
            Version::Three,
            false,
            (name, 4 + name.len() + 32, 36),
            "names",
        );
        assert!(is_found(&made), "{name}");
    }
    let long = format!("{longest}-");
    let made = Made::new(
        Version::Three,
        false,
        (&long, 4 + long.len() + 32, 36),
        "names",
    );
    assert!(!is_found(&made));
    let made = Made::new(Version::Three, false, ALGORITHMS[0], "names");
    for other in ["ssh-ed448", "ssh-ed2551", "ssh-ed255199", "ssh-rsa"] {
        let first = format!("PuTTY-User-Key-File-3: {other}");
        assert!(!is_found(&made.replaced(0, &first)), "{other}");
    }
    let key = filler("names key", 32);
    let private = filler("names private", 36);
    let name = ssh_string(b"ssh-ed25519");
    let publics = [
        [ssh_string(b"ssh-ed25518"), ssh_string(&key)].concat(),
        [ssh_string(b"Ssh-ed25519"), ssh_string(&key)].concat(),
        [&12_u32.to_be_bytes()[..], b"ssh-ed25519x", &key].concat(),
        [&10_u32.to_be_bytes()[..], b"ssh-ed2551", &key].concat(),
        ssh_string(&key),
        name[..14].to_vec(),
        name[..3].to_vec(),
    ];
    for public in publics {
        let made = Made::with(
            Version::Three,
            false,
            "ssh-ed25519",
            &public,
            &private,
            "names",
        );
        assert!(!is_found(&made), "{public:02x?}");
    }
    let right = [name, ssh_string(&key)].concat();
    let made = Made::with(
        Version::Three,
        false,
        "ssh-ed25519",
        &right,
        &private,
        "names",
    );
    assert!(is_found(&made));
}

#[test]
fn encryption_is_none_or_aes256_cbc() {
    let made = Made::new(Version::Two, false, ALGORITHMS[0], "encryption");
    let index = made.line("Encryption");
    for value in [
        "aes128-cbc",
        "aes256-ctr",
        "NONE",
        "None",
        "",
        "none none",
        "nonee",
        "aes256-cbc-hmac",
    ] {
        let encryption = format!("Encryption: {value}");
        assert!(!is_found(&made.replaced(index, &encryption)), "{value}");
    }
}

#[test]
fn counts_of_lines_match_the_lines_that_follow() {
    let made = Made::new(Version::Three, true, ALGORITHMS[2], "counts");
    for header in ["Public-Lines", "Private-Lines"] {
        let index = made.line(header);
        let count: usize = made.lines[index][header.len() + 2..].parse().unwrap();
        let wrong = [
            (count - 1).to_string(),
            (count + 1).to_string(),
            "0".to_owned(),
            format!("+{count}"),
            format!("-{count}"),
            format!("{count}x"),
            format!("0x{count}"),
            format!("{count}.0"),
            String::new(),
        ];
        for value in wrong {
            let line = format!("{header}: {value}");
            assert!(!is_found(&made.replaced(index, &line)), "{line}");
        }
        for zeros in [3, 1000] {
            let line = format!("{header}: {}{count}", "0".repeat(zeros));
            assert!(is_found(&made.replaced(index, &line)), "{line}");
        }
    }
}

#[test]
fn a_count_is_below_puttys_limit_of_5461_lines() {
    let public = [ssh_string(b"ssh-ed25519"), filler("limit public", 32)].concat();
    for (lines, below) in [(5460, true), (5461, false)] {
        let private = filler("limit", lines * 48);
        let made = Made::with(
            Version::Three,
            false,
            "ssh-ed25519",
            &public,
            &private,
            "limit",
        );
        let header = &made.lines[made.line("Private-Lines")];
        assert_eq!(header, &format!("Private-Lines: {lines}"));
        assert_eq!(is_found(&made), below, "{lines}");
    }
}

/// `made` with `lines` for the lines of its private part.
fn with_private(made: &Made, lines: &[String]) -> Made {
    let header = made.line("Private-Lines");
    let mut changed = made.clone();
    changed.lines.truncate(header);
    changed
        .lines
        .push(format!("Private-Lines: {}", lines.len()));
    changed.lines.extend_from_slice(lines);
    changed.lines.push(made.lines.last().unwrap().clone());
    changed
}

/// The lines of `made`'s private part.
fn private_lines(made: &Made) -> Vec<String> {
    let header = made.line("Private-Lines");
    made.lines[header + 1..made.lines.len() - 1].to_vec()
}

#[test]
fn lines_of_base64_have_at_most_64_characters_in_groups_of_four() {
    let made = Made::new(Version::Three, false, ALGORITHMS[2], "lines");
    let lines = private_lines(&made);
    assert!(is_found(&with_private(&made, &lines)));
    let halves: Vec<String> = lines
        .iter()
        .flat_map(|line| {
            let (first, second) = line.split_at(line.len() / 2);
            [first.to_owned(), second.to_owned()]
        })
        .collect();
    assert!(is_found(&with_private(&made, &halves)));
    for moved in [4, 2, 1] {
        let mut changed = lines.clone();
        let taken: String = changed[1].drain(..moved).collect();
        changed[0].push_str(&taken);
        assert!(!is_found(&with_private(&made, &changed)), "{moved} moved");
        let mut changed = lines.clone();
        let taken: String = changed[0].drain(..moved).collect();
        changed[1].insert_str(0, &taken);
        assert!(
            !is_found(&with_private(&made, &changed)),
            "{moved} moved back"
        );
    }
    let replace = |at: usize, with: &str| {
        let mut changed = lines.clone();
        changed[0].replace_range(at..at + with.len(), with);
        is_found(&with_private(&made, &changed))
    };
    // Characters of the first line's second group, which takes characters 4 to 7.
    for (at, with, read) in [
        (6, "==", true),
        (7, "=", true),
        (6, "=", false),
        (7, "==", false),
        (4, "=", false),
        (5, "=", false),
        (8, "=", false),
        (6, "*", false),
        (6, "-", false),
        (6, "_", false),
        (6, ".", false),
        (6, " ", false),
    ] {
        assert_eq!(replace(at, with), read, "{with:?} at {at}");
    }
}

#[test]
fn the_private_part_holds_a_byte_and_whole_blocks_when_encrypted() {
    let public = [ssh_string(b"ssh-ed25519"), filler("private public", 32)].concat();
    let make = |version, encrypted, len| {
        let private = filler("private", len);
        Made::with(
            version,
            encrypted,
            "ssh-ed25519",
            &public,
            &private,
            "private",
        )
    };
    for version in [Version::Two, Version::Three] {
        assert!(is_found(&make(version, false, 1)));
        assert!(!is_found(&make(version, false, 0)));
        for (len, read) in [(16, true), (48, true), (40, false), (8, false), (0, false)] {
            assert_eq!(
                is_found(&make(version, true, len)),
                read,
                "{version:?}, {len}"
            );
        }
    }
}

#[test]
fn argon2_parameters_open_the_private_part_of_an_encrypted_key_of_version_3() {
    let made = Made::new(Version::Three, true, ALGORITHMS[0], "argon2");
    assert!(is_found(&made));
    let derivation = made.line("Key-Derivation");
    let salt = made.line("Argon2-Salt");
    let mut without = made.clone();
    without.lines.drain(derivation..=salt);
    assert!(!is_found(&without));
    let parameters = made.lines[derivation..=salt].to_vec();
    for (version, encrypted) in [(Version::Two, true), (Version::Three, false)] {
        let mut with = Made::new(version, encrypted, ALGORITHMS[0], "argon2");
        let at = with.line("Private-Lines");
        with.lines.splice(at..at, parameters.iter().cloned());
        assert!(!is_found(&with), "{version:?}, {encrypted}");
    }
    for (value, read) in [
        ("Argon2d", true),
        ("Argon2i", true),
        ("Argon2id", true),
        ("argon2id", false),
        ("Argon2", false),
        ("Argon2idd", false),
        ("scrypt", false),
        ("", false),
    ] {
        let line = format!("Key-Derivation: {value}");
        assert_eq!(is_found(&made.replaced(derivation, &line)), read, "{line}");
    }
    let zeros = format!("{}8192", "0".repeat(1000));
    for index in derivation + 1..salt {
        let name = made.lines[index].split(':').next().unwrap().to_owned();
        for (value, read) in [
            ("4294967295", true),
            ("0", true),
            ("000000000000000008192", true),
            (zeros.as_str(), true),
            ("4294967296", false),
            ("18446744073709551615", false),
            ("18446744073709551616", false),
            ("99999999999999999999", false),
            ("", false),
            ("-1", false),
            ("+8", false),
            ("8k", false),
        ] {
            let line = format!("{name}: {value}");
            assert_eq!(is_found(&made.replaced(index, &line)), read, "{line}");
        }
    }
    let long = "0f".repeat(1024);
    let odd = format!("{long}0");
    for (value, read) in [
        ("", true),
        ("00", true),
        ("0F1e", true),
        (long.as_str(), true),
        ("0", false),
        ("abc", false),
        (odd.as_str(), false),
        ("zz", false),
        ("0x00", false),
    ] {
        let line = format!("Argon2-Salt: {value}");
        assert_eq!(is_found(&made.replaced(salt, &line)), read, "{line}");
    }
}

#[test]
fn the_mac_has_the_digits_of_its_version() {
    let digits = hex(&filler("mac digits", 40));
    for version in [Version::Two, Version::Three] {
        let made = Made::new(version, false, ALGORITHMS[0], "mac");
        let index = made.line("Private-MAC");
        let count = made.lines[index].len() - "Private-MAC: ".len();
        for (len, read) in [
            (count, true),
            (count - 1, false),
            (count + 1, false),
            (104 - count, false),
        ] {
            let line = format!("Private-MAC: {}", &digits[..len]);
            assert_eq!(
                is_found(&made.replaced(index, &line)),
                read,
                "{version:?}, {len}"
            );
        }
        let upper = made.lines[index]
            .replace("Private-MAC: ", "")
            .to_uppercase();
        assert!(is_found(
            &made.replaced(index, &format!("Private-MAC: {upper}"))
        ));
        let hash = made.lines[index].replace("Private-MAC", "Private-Hash");
        assert!(!is_found(&made.replaced(index, &hash)));
        let mut other = made.lines[index].clone();
        other.replace_range(20..21, "g");
        assert!(!is_found(&made.replaced(index, &other)));
        let file = made.text("\n");
        for after in ["g", "0", "Z"] {
            let text = format!("{file}{after}");
            assert_eq!(found(&text), [], "{after:?}");
        }
        for after in ["\"", " ", "\n", "\r\n", ",", "<", "_x", "-"] {
            let text = format!("{file}{after}");
            assert_eq!(found(&text), expected(&made, &file), "{after:?}");
        }
    }
}

#[test]
fn a_comment_holds_any_characters_but_a_line_break() {
    let made = Made::new(Version::Three, false, ALGORITHMS[0], "comment");
    let index = made.line("Comment");
    let long = "x".repeat(100_000);
    for comment in [
        "",
        "rsa-key-20261216",
        "Jo's key: \"work\" é 日本 / + = - PuTTY-User-Key-File-3:",
        &long,
    ] {
        let line = format!("Comment: {comment}");
        assert!(is_found(&made.replaced(index, &line)), "{comment}");
    }
    for comment in ["a\rb", "a\nb"] {
        let line = format!("Comment: {comment}");
        assert!(!is_found(&made.replaced(index, &line)), "{comment:?}");
    }
}

#[test]
fn the_backslashes_of_a_file_are_its_own() {
    let made = Made::new(Version::Three, false, ALGORITHMS[0], "backslashes");
    let index = made.line("Comment");
    let comment = "Comment: C:\\new\\rsa\\t\\u0041 \\\\n \\";
    for newline in ["\n", "\r\n", "\r"] {
        let file = made.replaced(index, comment).text(newline);
        assert!(whole(&made, &file), "{newline:?}");
    }
}

/// Texts that hold the first line of a key file, or something like a key file, and no key.
const NO_KEY: &[&str] = &[
    "PuTTY-User-Key-File-3: ssh-ed25519",
    "if line.startswith(\"PuTTY-User-Key-File-\"):",
    "Look for a first line such as PuTTY-User-Key-File-3: ssh-ed25519 in the .ppk file.",
    "pattern = r\"^PuTTY-User-Key-File-(\\d+): (\\S+)$\"",
    "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nComment: rsa-key-20120101\nPublic-Lines: 6\n\
     ...\nPrivate-Lines: 14\n...\nPrivate-MAC: ...",
    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: <comment>\nPublic-Lines: 2\n\
     <public key>\nPrivate-Lines: 1\n<private key>\nPrivate-MAC: <mac>",
    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: x\nPublic-Lines: 2\n\
     AAAAC3NzaC1lZDI1NTE5AAAAI...\n",
    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: x\nPublic-Lines: 1\nAAAA\n\
     Private-Lines: 1\nAAAA\n\
     Private-MAC: 0000000000000000000000000000000000000000000000000000000000000000",
    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: x\nPublic-Lines: 1\n\
     AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
     Private-Lines: 1\nAAAA\n\
     Private-MAC: 0000000000000000000000000000000000000000000000000000000000000000",
];

#[test]
fn prose_code_and_placeholders_hold_no_key() {
    for text in NO_KEY {
        assert_eq!(found(text), [], "{text}");
    }
}

#[test]
fn key_files_next_to_other_key_files_are_each_found() {
    let first = Made::new(Version::Two, true, ALGORITHMS[2], "first");
    let second = Made::new(Version::Three, false, ALGORITHMS[0], "second");
    let (one, two) = (first.text("\n"), second.text("\n"));
    let text = format!("{one}\n{two}\n");
    assert_eq!(
        found(&text),
        [
            (first.version, first.encrypted, one.as_str()),
            (second.version, second.encrypted, two.as_str())
        ]
    );
    let broken = format!("{}\n{two}", first.lines[..5].join("\n"));
    assert_eq!(found(&broken), expected(&second, &two));
}

#[test]
fn the_repository_documents_and_sources_hold_no_key() {
    for (name, text) in [
        (
            "THREAT_MODEL.md",
            include_str!("../../../../THREAT_MODEL.md"),
        ),
        ("CLAUDE.md", include_str!("../../../../CLAUDE.md")),
        ("ppk.rs", include_str!("../ppk.rs")),
        ("testing.rs", include_str!("testing.rs")),
        ("tests.rs", include_str!("tests.rs")),
    ] {
        assert_eq!(find(text), [], "{name}");
    }
}

#[test]
fn a_finding_holds_no_character_of_the_key() {
    for made in every("no character") {
        let text = made.text("\n");
        let shown = format!("{:?}", find(&text));
        let characters: Vec<char> = made
            .lines
            .iter()
            .filter(|line| !line.contains(": ") || line.starts_with("Private-MAC"))
            .flat_map(|line| line.chars())
            .collect();
        for window in characters.windows(6) {
            let window: String = window.iter().collect();
            assert!(!shown.contains(&window), "{}: {window}", made.lines[0]);
        }
    }
}

/// Checks that `keys` are well formed for `text`: key files in order without overlap, from the
/// start of a first line to the last digit of a MAC, at the positions of their ends.
fn assert_well_formed(text: &str, keys: &[Key]) {
    let mut previous = 0;
    for key in keys {
        let location = key.location;
        assert!(previous <= location.start && location.start < location.end);
        assert!(location.end <= text.len());
        previous = location.end;
        let file = &text[location.start..location.end];
        assert!(file.starts_with(MAGIC));
        assert!(file.ends_with(|c: char| c.is_ascii_hexdigit()));
        assert_eq!(location.first, position_at(text, location.start));
        assert_eq!(location.last, position_at(text, location.end - 1));
    }
}

/// Any version.
fn any_version() -> impl Strategy<Value = Version> {
    prop_oneof![Just(Version::Two), Just(Version::Three)]
}

/// Any algorithm.
fn any_algorithm() -> impl Strategy<Value = (&'static str, usize, usize)> {
    proptest::sample::select(ALGORITHMS.to_vec())
}

/// The indexes of `made`'s lines of base64.
fn base64_lines(made: &Made) -> Vec<usize> {
    let mut lines = Vec::new();
    for header in ["Public-Lines", "Private-Lines"] {
        let index = made.line(header);
        let count: usize = made.lines[index][header.len() + 2..].parse().unwrap();
        lines.extend(index + 1..=index + count);
    }
    lines
}

proptest! {
    #[test]
    fn any_text_gives_well_formed_findings(text in "\\PC*") {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn pieces_of_key_files_give_well_formed_findings(
        text in concat!(
            "(PuTTY-User-Key-File-[123]: (ssh-ed25519|ssh-rsa)|Encryption: (none|aes256-cbc)",
            "|Comment: [a-z]{0,4}|(Public|Private)-Lines: [0-3]|Key-Derivation: Argon2id",
            "|Argon2-(Memory|Passes|Parallelism): [0-9]{1,3}|Argon2-Salt: [0-9a-f]{0,4}",
            "|Private-MAC: [0-9a-f]{40}([0-9a-f]{24})?|AAAAC3NzaC1lZDI1NTE5|[A-Za-z0-9+/]{4,8}",
            "|={1,2}|[\r\n \t]|\\\\[nr]){0,64}",
        ),
    ) {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn a_key_among_any_text_is_found_once_where_it_is(
        version in any_version(),
        encrypted in any::<bool>(),
        algorithm in any_algorithm(),
        label in "[a-z]{1,8}",
        holder in proptest::sample::select(HOLDERS.to_vec()),
        before in "\\PC{0,40}",
        after in "([^A-Za-z0-9\\\\]\\PC{0,40})?",
    ) {
        let made = Made::new(version, encrypted, algorithm, &label);
        let file = held(&made.text("\n"), holder);
        let text = format!("{before}{file}{after}");
        let keys = find(&text);
        prop_assert_eq!(keys.len(), 1);
        prop_assert_eq!(keys[0].version, version);
        prop_assert_eq!(keys[0].encrypted, encrypted);
        prop_assert_eq!(keys[0].location.start, before.len());
        prop_assert_eq!(keys[0].location.end, before.len() + file.len());
        assert_well_formed(&text, &keys);
    }

    #[test]
    fn a_character_changed_in_the_private_part_keeps_the_key(
        version in any_version(),
        encrypted in any::<bool>(),
        algorithm in any_algorithm(),
        line in any::<Index>(),
        at in any::<Index>(),
        character in "[A-Za-z0-9+/]",
    ) {
        let made = Made::new(version, encrypted, algorithm, "changed");
        let header = made.line("Private-Lines");
        let lines = private_lines(&made);
        let index = header + 1 + line.index(lines.len());
        let mut characters: Vec<char> = made.lines[index].chars().collect();
        let data = characters.iter().take_while(|&&c| c != '=').count();
        characters[at.index(data)] = character.chars().next().unwrap();
        let changed = made.replaced(index, &characters.into_iter().collect::<String>());
        prop_assert!(is_found(&changed));
    }

    #[test]
    fn a_character_cut_from_a_line_of_base64_loses_the_key(
        version in any_version(),
        encrypted in any::<bool>(),
        algorithm in any_algorithm(),
        line in any::<Index>(),
        at in any::<Index>(),
    ) {
        let made = Made::new(version, encrypted, algorithm, "cut");
        let lines = base64_lines(&made);
        let index = lines[line.index(lines.len())];
        let mut characters: Vec<char> = made.lines[index].chars().collect();
        characters.remove(at.index(characters.len()));
        let cut = made.replaced(index, &characters.into_iter().collect::<String>());
        prop_assert!(!is_found(&cut));
    }
}
