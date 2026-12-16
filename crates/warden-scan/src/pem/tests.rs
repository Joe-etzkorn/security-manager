//! UT-DET-pem, UT-DET-ssh and PT-DET-pem (`THREAT_MODEL.md` T13): keys made at test time in every
//! format are found with their format and encryption, in files and in strings that escape their
//! line breaks, with their exact location; the headers of the traditional format tell an encrypted
//! key; truncated blocks, placeholders, blocks that end with another label and bytes with another
//! layout give nothing; labels of other things are not read; prose, code and this repository hold
//! no key; findings never hold a character of a key; and any text gives well-formed findings.

use proptest::prelude::*;

use super::testing::{KINDS, Kind, Made, base64, filler, ssh_string, tlv};
use super::*;
use crate::location::Position;

/// The keys `text` holds, as (format, encrypted, text of the block).
fn found(text: &str) -> Vec<(Format, bool, &str)> {
    find(text)
        .iter()
        .map(|key| {
            (
                key.format,
                key.encrypted,
                &text[key.location.start..key.location.end],
            )
        })
        .collect()
}

/// What `text`, holding `made`'s block once as `block`, must give.
fn expected<'t>(made: &Made, block: &'t str) -> Vec<(Format, bool, &'t str)> {
    vec![(made.format, made.encrypted, block)]
}

#[test]
fn every_format_is_found_with_its_encryption() {
    for kind in KINDS {
        let made = kind.make("every format");
        let block = made.block("\n");
        let text = format!("{block}\n");
        assert_eq!(found(&text), expected(&made, &block), "{kind:?}");
    }
}

/// How a file or a string holds a block: what it puts for each line break, and the characters it
/// escapes.
const HOLDERS: &[(&str, &str)] = &[
    ("file", "\n"),
    ("Windows file", "\r\n"),
    ("old Mac file", "\r"),
    ("JSON string", "\\n"),
    ("JSON string from Windows", "\\r\\n"),
    ("JSON in a JSON string", "\\\\n"),
    ("PHP JSON string", "\\n /"),
    (".NET JSON string", "\\n +"),
    ("YAML block", "\n    "),
    ("tabbed", "\n\t"),
    ("one line", " "),
    ("one run", ""),
];

/// `block`, written with line feeds, as `holder` holds it.
fn held(block: &str, (_, holder): (&str, &str)) -> String {
    let (newline, escaped) = holder.split_once(' ').unwrap_or((holder, ""));
    let block = block.replace('\n', newline);
    match escaped {
        "/" => block.replace('/', "\\/"),
        "+" => block.replace('+', "\\u002B"),
        _ => block,
    }
}

/// Text around a held block, with `@` where it goes.
const AROUND: &[&str] = &[
    "@",
    "@\n",
    "PRIVATE_KEY=\"@\"\n",
    "{\"type\": \"service_account\", \"private_key\": \"@\\n\", \"client_id\": \"1\"}",
    "  private_key_pem = <<EOT\n@\nEOT\n",
    "key: |\n    @\n",
    "```\n@\n```\n",
    "<PrivateKey>@</PrivateKey>",
    "-- see below --\n@\n-- end --",
    "é日本\n\t@ trailing text",
];

#[test]
fn blocks_are_found_wherever_files_and_strings_hold_them() {
    let kinds = [
        Kind::Pkcs8Rsa,
        Kind::EncryptedRsa,
        Kind::Ec,
        Kind::OpenSshEd25519,
        Kind::AeadOpenSsh,
    ];
    for kind in kinds {
        let made = kind.make("holders");
        let block = made.block("\n");
        for &holder in HOLDERS {
            // A block whose lines are joined keeps no line to end its headers.
            if !made.headers.is_empty() && matches!(holder.0, "one line" | "one run") {
                continue;
            }
            let block = held(&block, holder);
            for around in AROUND {
                let text = around.replacen('@', &block, 1);
                assert_eq!(
                    found(&text),
                    expected(&made, &block),
                    "{kind:?} in a {} around {around:?}",
                    holder.0
                );
            }
        }
    }
}

#[test]
fn headers_are_lost_when_the_lines_of_a_block_are_joined() {
    let made = Kind::EncryptedRsa.make("joined");
    for holder in [("one line", " "), ("one run", "")] {
        assert_eq!(found(&held(&made.block("\n"), holder)), [], "{}", holder.0);
    }
}

#[test]
fn the_location_spans_the_block_from_its_first_dash_to_its_last() {
    let made = Kind::OpenSshEd25519.make("location");
    let block = made.block("\r\n");
    let before = "é\r\nkey:\t";
    let text = format!("{before}{block}\r\nafter");
    let keys = find(&text);
    assert_eq!(keys.len(), 1);
    let location = keys[0].location;
    assert_eq!(location.start, before.len());
    assert_eq!(location.end, before.len() + block.len());
    assert_eq!(location.first, Position { line: 2, column: 6 });
    let lines = block.split("\r\n").count();
    let last = "-----END OPENSSH PRIVATE KEY-----".len();
    assert_eq!(
        location.last,
        Position {
            line: 1 + lines,
            column: last
        }
    );
}

/// A block with `label`, `headers` and the base64 of `bytes` in lines of 64 characters.
fn traditional(label: &str, headers: &[&str], bytes: &[u8]) -> String {
    let mut block = format!("-----BEGIN {label}-----\n");
    for header in headers {
        block.push_str(header);
        block.push('\n');
    }
    let characters: Vec<char> = base64(bytes).chars().collect();
    for line in characters.chunks(64) {
        block.extend(line);
        block.push('\n');
    }
    block.push_str(&format!("-----END {label}-----"));
    block
}

#[test]
fn headers_of_the_traditional_format_tell_an_encrypted_key() {
    let cipher = filler("ciphertext", 1200);
    let der = Kind::Rsa.make("headers").bytes;
    let dek = "DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF";
    let cases: &[(&[&str], &[u8], Option<bool>)] = &[
        (&["Proc-Type: 4,ENCRYPTED", dek, ""], &cipher, Some(true)),
        (&["Proc-Type: 4,ENCRYPTED", ""], &cipher, Some(true)),
        (&[dek, "Proc-Type: 4,ENCRYPTED", ""], &cipher, Some(true)),
        (&["Proc-Type:4,ENCRYPTED", dek, "  "], &cipher, Some(true)),
        (
            &["  Proc-Type :\t4, ENCRYPTED ", dek, ""],
            &cipher,
            Some(true),
        ),
        (&["Proc-Type: 4,MIC-ONLY", ""], &der, Some(false)),
        (&["Comment: \"made by hand\"", ""], &der, Some(false)),
        (&["proc-type: 4,encrypted", dek, ""], &der, Some(false)),
        (&["Proc-Type: 4,ENCRYPTED,X", dek, ""], &der, Some(false)),
        (&["Proc-Type: 4,MIC-ONLY", ""], &cipher, None),
        (&["Proc-Type: 4,ENCRYPTED", dek], &cipher, None),
        (&["Proc-Type: 4,ENCRYPTED", dek, ""], &cipher[..1199], None),
        (
            &["Proc-Type: 4,ENCRYPTED", dek, ""],
            &cipher[..8],
            Some(true),
        ),
        (&["Proc-Type: 4,ENCRYPTED", dek, ""], &[], None),
    ];
    for &(headers, bytes, encrypted) in cases {
        let block = traditional("RSA PRIVATE KEY", headers, bytes);
        let want: Vec<(Format, bool, &str)> = encrypted
            .map(|encrypted| (Format::Rsa, encrypted, block.as_str()))
            .into_iter()
            .collect();
        assert_eq!(found(&block), want, "{headers:?}, {} bytes", bytes.len());
    }
}

#[test]
fn headers_end_within_eight_lines_of_at_most_256_units() {
    let cipher = filler("ciphertext", 1200);
    let mut headers = vec!["Proc-Type: 4,ENCRYPTED"; 7];
    headers.push("");
    let seven = traditional("EC PRIVATE KEY", &headers, &cipher);
    assert_eq!(found(&seven), [(Format::Ec, true, seven.as_str())]);
    headers.insert(0, "Comment: one more");
    assert_eq!(found(&traditional("EC PRIVATE KEY", &headers, &cipher)), []);
    let long = format!("Comment: {}", "x".repeat(255 - "Comment: ".len()));
    let fits = traditional(
        "DSA PRIVATE KEY",
        &["Proc-Type: 4,ENCRYPTED", &long, ""],
        &cipher,
    );
    assert_eq!(found(&fits), [(Format::Dsa, true, fits.as_str())]);
    let longer = format!("{long}x");
    let over = traditional(
        "DSA PRIVATE KEY",
        &["Proc-Type: 4,ENCRYPTED", &longer, ""],
        &cipher,
    );
    assert_eq!(found(&over), []);
}

#[test]
fn only_the_traditional_format_has_headers() {
    for kind in [Kind::Pkcs8Rsa, Kind::EncryptedPkcs8, Kind::OpenSshEd25519] {
        let made = kind.make("no headers");
        let block = traditional(made.label, &["Proc-Type: 4,ENCRYPTED", ""], &made.bytes);
        assert_eq!(found(&block), [], "{kind:?}");
    }
}

#[test]
fn truncated_blocks_are_not_keys() {
    // The bytes of an encrypted key of the traditional format are checked by their length alone,
    // as the next test shows.
    for kind in KINDS.into_iter().filter(|&kind| kind != Kind::EncryptedRsa) {
        let made = kind.make("truncated");
        let text = made.base64();
        let len = text.len();
        let quarter = len / 16 * 4;
        let cut = [
            text[..len - 4].to_owned(),
            text[..len / 2].to_owned(),
            format!("{}{}", &text[..quarter], &text[2 * quarter..]),
            format!("{}...", &text[..len / 2]),
            String::new(),
        ];
        for body in cut {
            let block = made.block_with(&body, made.width, "\n");
            assert_eq!(found(&block), [], "{kind:?}: {body}");
        }
    }
}

#[test]
fn an_encrypted_key_of_the_traditional_format_is_checked_by_its_length_alone() {
    let made = Kind::EncryptedRsa.make("length");
    let text = made.base64();
    assert_eq!(text.len(), 1600);
    // A multiple of 32 characters is a multiple of 24 bytes, so of 8.
    for (characters, whole) in [
        (1600, true),
        (1568, true),
        (800, true),
        (32, true),
        (1596, false),
        (1599, false),
        (1584, false),
        (4, false),
        (0, false),
    ] {
        let block = made.block_with(&text[..characters], made.width, "\n");
        assert_eq!(found(&block).len(), usize::from(whole), "{characters}");
    }
}

/// Texts that hold the boundaries of a block, or something like a block, and no key.
const NO_KEY: &[&str] = &[
    "-----BEGIN PRIVATE KEY-----",
    "if pem.startswith(\"-----BEGIN PRIVATE KEY-----\"):",
    "const BEGIN: &str = \"-----BEGIN RSA PRIVATE KEY-----\";",
    "key = \"-----BEGIN PRIVATE KEY-----\\n\" + body \
     + \"\\n-----END PRIVATE KEY-----\\n\"",
    "re.compile(r\"-----BEGIN (RSA |EC )?PRIVATE KEY-----.*?\
     -----END (RSA |EC )?PRIVATE KEY-----\")",
    "Paste it between -----BEGIN PRIVATE KEY----- and -----END PRIVATE KEY----- lines.",
    "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\n\n\n-----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\n{{ private_key }}\n-----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\n${PRIVATE_KEY}\n-----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\n<your private key>\n-----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\nYOUR_PRIVATE_KEY\n-----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\n\
     MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n\
     -----END RSA PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
     DEK-Info: DES-EDE3-CBC,3F17F5316E2BAC89\n\n...base64 encoded data...\n\
     -----END RSA PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\n\
     XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n\
     -----END PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\n\
     AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
     -----END PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----\n\
     b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
     -----END OPENSSH PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----\n<redacted>\n-----END OPENSSH PRIVATE KEY-----",
    "ssh-keygen writes -----BEGIN OPENSSH PRIVATE KEY----- blocks; see PROTOCOL.key.",
];

#[test]
fn prose_code_and_placeholders_hold_no_key() {
    for text in NO_KEY {
        assert_eq!(found(text), [], "{text}");
    }
}

#[test]
fn a_der_sequence_must_hold_the_whole_key_and_open_with_its_version() {
    let content = |len: usize| [&[0x02, 0x01, 0x00][..], &filler("content", len - 3)].concat();
    let block = |bytes: &[u8]| traditional("PRIVATE KEY", &[], bytes);
    for len in [4, 127, 128, 255, 256, 65_535, 65_536, 70_000] {
        let text = block(&tlv(0x30, &content(len)));
        assert_eq!(
            found(&text),
            [(Format::Pkcs8, false, text.as_str())],
            "{len}"
        );
    }
    let short = content(32);
    let lengths: &[(&[u8], bool)] = &[
        (&[0x30, 0x20], true),
        (&[0x30, 0x81, 0x20], true),
        (&[0x30, 0x82, 0x00, 0x20], true),
        (&[0x30, 0x83, 0x00, 0x00, 0x20], true),
        (&[0x30, 0x84, 0x00, 0x00, 0x00, 0x20], false),
        (&[0x30, 0x21], false),
        (&[0x30, 0x1f], false),
        (&[0x31, 0x20], false),
        (&[0x04, 0x20], false),
    ];
    for &(head, valid) in lengths {
        let text = block(&[head, &short].concat());
        let want: Vec<(Format, bool, &str)> = valid
            .then_some((Format::Pkcs8, false, text.as_str()))
            .into_iter()
            .collect();
        assert_eq!(found(&text), want, "{head:02x?}");
    }
    // A first length byte of 0x80 is BER's indefinite length, which DER does not use, and no
    // length of 128.
    let indefinite = block(&[&[0x30, 0x80][..], &content(128)].concat());
    assert_eq!(found(&indefinite), []);
    for version in [
        [0x02, 0x01, 0x01],
        [0x02, 0x01, 0x02],
        [0x02, 0x02, 0x00],
        [0x04, 0x01, 0x00],
    ] {
        let bytes = tlv(0x30, &[&version[..], &filler("version", 40)].concat());
        let valid = version == [0x02, 0x01, 0x01];
        assert_eq!(
            found(&block(&bytes)).len(),
            usize::from(valid),
            "{version:02x?}"
        );
    }
}

#[test]
fn an_encrypted_pkcs8_key_opens_with_its_algorithm() {
    let encrypted = Kind::EncryptedPkcs8.make("opening").bytes;
    let plain = Kind::Pkcs8Rsa.make("opening").bytes;
    let block = |label: &str, bytes: &[u8]| traditional(label, &[], bytes);
    assert_eq!(found(&block("ENCRYPTED PRIVATE KEY", &plain)), []);
    assert_eq!(found(&block("PRIVATE KEY", &encrypted)), []);
    for label in ["RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY"] {
        assert_eq!(found(&block(label, &encrypted)), [], "{label}");
    }
}

/// A case of OpenSSH's layout: its name, its parts, and whether the key is found encrypted, if it
/// is found.
type Case<'a> = (&'a str, Vec<&'a [u8]>, Option<bool>);

/// A block of OpenSSH's format holding `parts`, end to end.
fn openssh_block(parts: &[&[u8]]) -> String {
    traditional("OPENSSH PRIVATE KEY", &[], &parts.concat())
}

#[test]
fn openssh_keys_have_its_layout() {
    let magic = MAGIC;
    let none = ssh_string(b"none");
    let aes = ssh_string(b"aes256-ctr");
    let bcrypt = ssh_string(b"bcrypt");
    let empty = ssh_string(b"");
    let options = ssh_string(&filler("options", 20));
    let one = 1_u32.to_be_bytes();
    let public = ssh_string(&filler("public", 51));
    let private = ssh_string(&filler("private", 136));
    let tag = filler("tag", 16);
    let (zero, two) = (0_u32.to_be_bytes(), 2_u32.to_be_bytes());
    let (nonf, upper, nul) = (
        ssh_string(b"nonf"),
        ssh_string(b"NONE"),
        ssh_string(b"none\0"),
    );
    let (no_private, odd_private) = (ssh_string(b""), ssh_string(&filler("p", 12)));
    let (huge, all, big) = (
        0x7fff_ffff_u32.to_be_bytes(),
        0xffff_ffff_u32.to_be_bytes(),
        0x0100_0000_u32.to_be_bytes(),
    );
    let cases: &[Case<'_>] = &[
        (
            "plain",
            vec![magic, &none, &none, &empty, &one, &public, &private],
            Some(false),
        ),
        (
            "encrypted",
            vec![magic, &aes, &bcrypt, &options, &one, &public, &private],
            Some(true),
        ),
        (
            "tag",
            vec![
                magic, &aes, &bcrypt, &options, &one, &public, &private, &tag,
            ],
            Some(true),
        ),
        (
            "tag on plain",
            vec![magic, &none, &none, &empty, &one, &public, &private, &tag],
            None,
        ),
        (
            "short tag",
            vec![
                magic,
                &aes,
                &bcrypt,
                &options,
                &one,
                &public,
                &private,
                &tag[1..],
            ],
            None,
        ),
        (
            "long tag",
            vec![
                magic,
                &aes,
                &bcrypt,
                &options,
                &one,
                &public,
                &private,
                &tag,
                &[0],
            ],
            None,
        ),
        (
            "one more byte",
            vec![magic, &none, &none, &empty, &one, &public, &private, &[0]],
            None,
        ),
        (
            "other magic",
            vec![
                b"openssh-key-v2\0",
                &none,
                &none,
                &empty,
                &one,
                &public,
                &private,
            ],
            None,
        ),
        (
            "no zero byte",
            vec![
                b"openssh-key-v1",
                &none,
                &none,
                &empty,
                &one,
                &public,
                &private,
            ],
            None,
        ),
        (
            "no key",
            vec![magic, &none, &none, &empty, &zero, &public, &private],
            None,
        ),
        (
            "two keys",
            vec![magic, &none, &none, &empty, &two, &public, &private],
            None,
        ),
        (
            "nonf",
            vec![magic, &nonf, &none, &empty, &one, &public, &private],
            Some(true),
        ),
        (
            "NONE",
            vec![magic, &upper, &none, &empty, &one, &public, &private],
            Some(true),
        ),
        (
            "none\\0",
            vec![magic, &nul, &none, &empty, &one, &public, &private],
            Some(true),
        ),
        (
            "empty private",
            vec![magic, &none, &none, &empty, &one, &public, &no_private],
            None,
        ),
        (
            "private of 12",
            vec![magic, &none, &none, &empty, &one, &public, &odd_private],
            None,
        ),
        (
            "private past the end",
            vec![
                magic,
                &none,
                &none,
                &empty,
                &one,
                &public,
                &private[..private.len() - 8],
            ],
            None,
        ),
        (
            "cipher past the end",
            vec![
                magic, &huge, b"none", &none, &empty, &one, &public, &private,
            ],
            None,
        ),
        (
            "options past the end",
            vec![magic, &none, &none, &all, &one, &public, &private],
            None,
        ),
        (
            "public past the end",
            vec![magic, &none, &none, &empty, &one, &big, &private],
            None,
        ),
    ];
    for (name, parts, encrypted) in cases {
        let block = openssh_block(parts);
        let want: Vec<(Format, bool, &str)> = encrypted
            .map(|encrypted| (Format::OpenSsh, encrypted, block.as_str()))
            .into_iter()
            .collect();
        assert_eq!(found(&block), want, "{name}");
    }
}

#[test]
fn labels_of_other_things_are_not_read() {
    let body = Kind::Pkcs8Rsa.make("labels").bytes;
    for label in [
        "PUBLIC KEY",
        "RSA PUBLIC KEY",
        "CERTIFICATE",
        "CERTIFICATE REQUEST",
        "X509 CRL",
        "EC PARAMETERS",
        "DH PARAMETERS",
        "PGP PRIVATE KEY BLOCK",
        "ANY PRIVATE KEY",
        "TSS2 PRIVATE KEY",
        "ENCRYPTED RSA PRIVATE KEY",
        "private key",
        "PRIVATE  KEY",
        "PRIVATE KEYS",
    ] {
        assert_eq!(found(&traditional(label, &[], &body)), [], "{label}");
    }
    let ssh2 = format!(
        "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n{}\n---- END SSH2 ENCRYPTED PRIVATE KEY ----",
        base64(&body)
    );
    assert_eq!(found(&ssh2), []);
}

#[test]
fn the_end_boundary_names_the_label_of_the_begin_boundary() {
    let made = Kind::Rsa.make("end");
    let good = made.block("\n");
    let swaps = [
        good.replace("-----END RSA PRIVATE KEY-----", "-----END PRIVATE KEY-----"),
        good.replace(
            "-----END RSA PRIVATE KEY-----",
            "-----END EC PRIVATE KEY-----",
        ),
        good.replace(
            "-----END RSA PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY----",
        ),
        good.replace(
            "-----END RSA PRIVATE KEY-----",
            "----END RSA PRIVATE KEY-----",
        ),
        good.replace(
            "-----END RSA PRIVATE KEY-----",
            "-----end RSA PRIVATE KEY-----",
        ),
        good.replace("-----END RSA PRIVATE KEY-----", ""),
        good.replace(
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY----",
        ),
    ];
    for text in swaps {
        assert_eq!(found(&text), [], "{text}");
    }
}

#[test]
fn blocks_next_to_other_blocks_are_each_found() {
    let first = Kind::Pkcs8Ed25519.make("first");
    let second = Kind::EncryptedOpenSsh.make("second");
    let (one, two) = (first.block("\n"), second.block("\n"));
    let certificate = traditional("CERTIFICATE", &[], &filler("certificate", 900));
    let text = format!("{certificate}\n{one}\n{certificate}\n{two}\n");
    assert_eq!(
        found(&text),
        [
            (first.format, first.encrypted, one.as_str()),
            (second.format, second.encrypted, two.as_str())
        ]
    );
    let glued = format!("{one}{two}");
    assert_eq!(found(&glued).len(), 2);
    let broken = format!("-----BEGIN PRIVATE KEY-----\nMIIE...\n{one}");
    assert_eq!(
        found(&broken),
        [(first.format, first.encrypted, one.as_str())]
    );
    let dangling = format!("-----BEGIN PRIVATE KEY-----\n{one}");
    assert_eq!(
        found(&dangling),
        [(first.format, first.encrypted, one.as_str())]
    );
}

#[test]
fn the_repository_documents_and_sources_hold_no_key() {
    for (name, text) in [
        (
            "THREAT_MODEL.md",
            include_str!("../../../../THREAT_MODEL.md"),
        ),
        ("CLAUDE.md", include_str!("../../../../CLAUDE.md")),
        ("Cargo.lock", include_str!("../../../../Cargo.lock")),
        ("pem.rs", include_str!("../pem.rs")),
        ("body.rs", include_str!("body.rs")),
        ("body/tests.rs", include_str!("body/tests.rs")),
        ("testing.rs", include_str!("testing.rs")),
        ("tests.rs", include_str!("tests.rs")),
    ] {
        assert_eq!(find(text), [], "{name}");
    }
}

#[test]
fn a_finding_holds_no_character_of_the_key() {
    for kind in KINDS {
        let made = kind.make("no character");
        let text = made.block("\n");
        let shown = format!("{:?}", find(&text));
        let characters: Vec<char> = made.base64().chars().collect();
        for window in characters.windows(6) {
            let window: String = window.iter().collect();
            assert!(!shown.contains(&window), "{kind:?}: {window}");
        }
    }
}

/// The position of the character at byte `offset` of `text`, counted without [`Positions`].
fn position_at(text: &str, offset: usize) -> Position {
    let before = &text[..offset];
    // A carriage return and a line feed together are one break.
    let breaks = before.matches(['\r', '\n']).count() - before.matches("\r\n").count();
    let line_start = before.rfind(['\r', '\n']).map_or(0, |at| at + 1);
    Position {
        line: 1 + breaks,
        column: 1 + before[line_start..].chars().count(),
    }
}

/// Checks that `keys` are well formed for `text`: blocks in order without overlap, from a begin
/// boundary of a label to the end boundary of the same label, at the positions of their ends.
fn assert_well_formed(text: &str, keys: &[Key]) {
    let mut previous = 0;
    for key in keys {
        let location = key.location;
        assert!(previous <= location.start && location.start < location.end);
        assert!(location.end <= text.len());
        previous = location.end;
        let block = &text[location.start..location.end];
        let (label, _, _) = LABELS
            .iter()
            .find(|(label, format, _)| {
                *format == key.format && block.starts_with(&format!("-----BEGIN {label}-----"))
            })
            .unwrap();
        assert!(block.ends_with(&format!("-----END {label}-----")));
        assert_eq!(location.first, position_at(text, location.start));
        assert_eq!(location.last, position_at(text, location.end - 1));
    }
}

/// Any kind.
fn any_kind() -> impl Strategy<Value = Kind> {
    proptest::sample::select(KINDS.to_vec())
}

/// Any holder of a block whose lines are kept.
fn any_holder() -> impl Strategy<Value = (&'static str, &'static str)> {
    proptest::sample::select(HOLDERS[..10].to_vec())
}

proptest! {
    #[test]
    fn any_text_gives_well_formed_findings(text in "\\PC*") {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn boundaries_base64_and_escapes_give_well_formed_findings(
        text in concat!(
            "(-----(BEGIN|END) (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
            "|[A-Za-z0-9+/]{1,8}|={1,3}|\\\\{1,3}[nrtu/]|\\\\u00[0-9A-F]{2}",
            "|[\r\n \t:,.-]|Proc-Type: 4,ENCRYPTED|MII|b3BlbnNzaC1rZXktdjEA){0,64}",
        ),
    ) {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn a_key_among_any_text_is_found_once_where_it_is(
        kind in any_kind(),
        label in "[a-z]{1,8}",
        holder in any_holder(),
        before in "\\PC{0,40}",
        after in "\\PC{0,40}",
    ) {
        let made = kind.make(&label);
        let block = held(&made.block("\n"), holder);
        let text = format!("{before}{block}{after}");
        let keys = find(&text);
        prop_assert_eq!(keys.len(), 1);
        prop_assert_eq!(keys[0].format, made.format);
        prop_assert_eq!(keys[0].encrypted, made.encrypted);
        prop_assert_eq!(keys[0].location.start, before.len());
        prop_assert_eq!(keys[0].location.end, before.len() + block.len());
        assert_well_formed(&text, &keys);
    }

    #[test]
    fn a_character_cut_or_added_after_the_decoded_fields_loses_the_key(
        kind in any_kind(),
        at in any::<proptest::sample::Index>(),
        character in "[A-Za-z0-9+/]",
        add in any::<bool>(),
    ) {
        let made = kind.make("cut");
        let mut characters: Vec<char> = made.base64().trim_end_matches('=').chars().collect();
        let padding = made.base64().len() - characters.len();
        let start = made.decoded_characters().min(characters.len() - 1);
        let at = start + at.index(characters.len() - start);
        if add {
            characters.insert(at, character.chars().next().unwrap());
        } else {
            characters.remove(at);
        }
        let body: String = characters.into_iter().chain("=".repeat(padding).chars()).collect();
        let block = made.block_with(&body, made.width, "\n");
        prop_assert_eq!(found(&block), []);
    }

    #[test]
    fn a_character_changed_after_the_decoded_fields_keeps_the_key(
        kind in any_kind(),
        at in any::<proptest::sample::Index>(),
        character in "[A-Za-z0-9+/]",
    ) {
        let made = kind.make("changed");
        let text = made.base64();
        let mut characters: Vec<char> = text.trim_end_matches('=').chars().collect();
        let padding = text.len() - characters.len();
        let start = made.decoded_characters().min(characters.len() - 1);
        let at = start + at.index(characters.len() - start);
        characters[at] = character.chars().next().unwrap();
        let body: String = characters.into_iter().chain("=".repeat(padding).chars()).collect();
        let block = made.block_with(&body, made.width, "\n");
        prop_assert_eq!(found(&block), expected(&made, &block));
    }
}
