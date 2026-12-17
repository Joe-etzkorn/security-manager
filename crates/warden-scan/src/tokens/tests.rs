//! UT-DET-tokens and PT-DET-tokens (`THREAT_MODEL.md` T13 and T27): tokens made at test time in
//! every form are found with their kind and their exact location, alone and where files keep them;
//! a token that touches a word, or whose length, alphabet, parts, checksum or prefix are not those
//! of its form, gives nothing, nor does a placeholder; prose, code and this repository hold no
//! token; findings never hold a character of a token; and any text gives well-formed findings.

use proptest::prelude::*;
use proptest::sample::Index;

use super::testing::{
    ALNUM, BASE32, BASE36, DIGITS, HEX, LETTERS, URL64, base36 as written, base64url, chars,
    crc32 as table_crc32, discord as made_discord, every, number, pypi, routable,
    stateless as made_stateless, telegram as made_telegram,
};
use super::*;
use crate::testing::{base64, filler, position_at};

/// The tokens `text` holds, as (kind, text of the token).
fn found(text: &str) -> Vec<(Kind, &str)> {
    find(text)
        .iter()
        .map(|token| (token.kind, &text[token.location.start..token.location.end]))
        .collect()
}

/// Whether `token`, with nothing around it, is found whole as a token of `kind`. A token found in
/// part, or of another kind, fails the test.
fn whole(kind: Kind, token: &str) -> bool {
    let tokens = found(token);
    assert!(
        tokens.is_empty() || tokens == [(kind, token)],
        "{token}: {tokens:?}"
    );
    !tokens.is_empty()
}

/// Whether nothing in `text` is found whole: the text is no token, or only part of one.
fn not_whole(text: &str) -> bool {
    found(text).iter().all(|&(_, token)| token != text)
}

/// `prefix` and `len` characters of `alphabet` made from `label`.
fn run_of(prefix: &str, label: &str, alphabet: &[u8], len: usize) -> String {
    format!("{prefix}{}", chars(label, alphabet, len))
}

/// `covered` and the CRC-32 of it, in base 36 as GitLab writes it.
fn with_checksum(covered: &str) -> String {
    format!(
        "{covered}{}",
        written(u64::from(table_crc32(covered.as_bytes())), 7)
    )
}

/// The place of `kind` in the list of kinds. The match lists every kind, so a kind added to
/// [`Kind`] fails to compile here until the tests make tokens of it.
const fn index(kind: Kind) -> usize {
    match kind {
        Kind::GitHubPersonalAccessToken => 0,
        Kind::GitHubFineGrainedToken => 1,
        Kind::GitHubOAuthToken => 2,
        Kind::GitHubUserToken => 3,
        Kind::GitHubInstallationToken => 4,
        Kind::GitHubRefreshToken => 5,
        Kind::GitLabAccessToken => 6,
        Kind::GitLabOAuthSecret => 7,
        Kind::GitLabDeployToken => 8,
        Kind::GitLabRunnerToken => 9,
        Kind::GitLabJobToken => 10,
        Kind::GitLabTriggerToken => 11,
        Kind::GitLabFeedToken => 12,
        Kind::GitLabIncomingMailToken => 13,
        Kind::GitLabAgentToken => 14,
        Kind::GitLabScimToken => 15,
        Kind::GitLabFeatureFlagToken => 16,
        Kind::NpmAccessToken => 17,
        Kind::PyPiApiToken => 18,
        Kind::SlackBotToken => 19,
        Kind::SlackUserToken => 20,
        Kind::SlackAppToken => 21,
        Kind::SlackConfigurationToken => 22,
        Kind::StripeLiveKey => 23,
        Kind::StripeTestKey => 24,
        Kind::AwsAccessKeyId => 25,
        Kind::AwsTemporaryAccessKeyId => 26,
        Kind::GoogleApiKey => 27,
        Kind::OpenAiApiKey => 28,
        Kind::AnthropicApiKey => 29,
        Kind::AnthropicAdminKey => 30,
        Kind::HuggingFaceToken => 31,
        Kind::SendGridApiKey => 32,
        Kind::DigitalOceanToken => 33,
        Kind::DiscordToken => 34,
        Kind::TelegramBotToken => 35,
    }
}

#[test]
fn every_kind_has_tokens_made_for_it() {
    let mut made = [false; 36];
    for (kind, _) in every("kinds") {
        made[index(kind)] = true;
    }
    assert_eq!(made, [true; 36]);
}

#[test]
fn every_rule_has_tokens_made_for_it() {
    let tokens = every("rules");
    for rule in &RULES {
        let prefix = core::str::from_utf8(rule.prefix).unwrap();
        assert!(
            tokens
                .iter()
                .any(|(kind, token)| *kind == rule.kind && token.starts_with(prefix)),
            "{prefix}"
        );
    }
}

#[test]
fn every_form_is_found_alone() {
    for (kind, token) in every("alone") {
        assert!(whole(kind, &token), "{token}");
    }
}

/// Texts that keep a token where `{}` is.
const HOLDERS: [&str; 18] = [
    "{}",
    "TOKEN={}\n",
    "TOKEN=\"{}\"\r\n",
    "{\"token\": \"{}\", \"other\": 1}",
    "token: {}\n",
    "export TOKEN='{}'\n",
    "curl --token {} https://example.com\n",
    "https://user:{}@example.com/repo.git\n",
    "Use `{}` here.",
    "({})",
    "<{}>",
    "{};",
    "a\tb\t{}\tc",
    "\"first\\n{}\\nlast\"",
    "\"first\\r{}\\tlast\"",
    "The token is {}.",
    "é ü {} ñ",
    "line one\nline two {}\nline three",
];

#[test]
fn every_form_is_found_where_files_keep_it() {
    for (kind, token) in every("held") {
        for holder in HOLDERS {
            let text = holder.replacen("{}", &token, 1);
            let start = holder.find("{}").unwrap();
            assert_eq!(found(&text), [(kind, token.as_str())], "{text}");
            assert_eq!(find(&text)[0].location.start, start, "{text}");
        }
    }
}

#[test]
fn a_finding_gives_the_place_of_its_token() {
    let mut text = String::from("é\r\n");
    let mut expected = Vec::new();
    for (index, (kind, token)) in every("place").into_iter().enumerate() {
        text.push_str(["\n", "\r\n", "\r", " \t", " é "][index % 5]);
        expected.push((kind, text.len(), text.len() + token.len()));
        text.push_str(&token);
    }
    let tokens = find(&text);
    assert_eq!(tokens.len(), expected.len());
    for (token, (kind, start, end)) in tokens.iter().zip(expected) {
        assert_eq!(token.kind, kind);
        assert_eq!(token.location.start, start);
        assert_eq!(token.location.end, end);
        assert_eq!(token.location.first, position_at(&text, start));
        assert_eq!(token.location.last, position_at(&text, end - 1));
    }
}

#[test]
fn a_token_that_touches_a_word_is_not_found() {
    for (_, token) in every("edges") {
        for c in ['x', 'Z', '0', '7', '_', '-'] {
            let before = format!("{c}{token}");
            assert!(
                find(&before).iter().all(|found| found.location.start != 1),
                "{before}"
            );
            let after = format!("{token}{c}");
            assert!(
                found(&after).iter().all(|&(_, found)| found != token),
                "{after}"
            );
        }
    }
}

#[test]
fn a_token_may_follow_an_escaped_line_break_or_tab() {
    for (kind, token) in every("escapes") {
        for escape in ["\\n", "\\r", "\\t", "\\\\n"] {
            let text = format!("\"a{escape}{token}\"");
            assert_eq!(found(&text), [(kind, token.as_str())], "{text}");
        }
        for letter in ["n", "\\x", "/n", "\\N", "\\nn"] {
            let text = format!("\"a{letter}{token}\"");
            assert!(
                found(&text).iter().all(|&(_, found)| found != token),
                "{text}"
            );
        }
    }
}

#[test]
fn runs_take_the_lengths_of_their_forms() {
    let forms: [(&str, Kind, &[u8], usize, bool); 35] = [
        ("ghp_", Kind::GitHubPersonalAccessToken, ALNUM, 36, true),
        ("gho_", Kind::GitHubOAuthToken, ALNUM, 36, true),
        ("ghu_", Kind::GitHubUserToken, ALNUM, 36, true),
        ("ghs_", Kind::GitHubInstallationToken, ALNUM, 36, true),
        ("ghr_", Kind::GitHubRefreshToken, ALNUM, 36, true),
        ("github_pat_", Kind::GitHubFineGrainedToken, ALNUM, 82, true),
        ("glpat-", Kind::GitLabAccessToken, URL64, 20, true),
        ("gloas-", Kind::GitLabOAuthSecret, URL64, 20, true),
        ("gldt-", Kind::GitLabDeployToken, URL64, 20, true),
        ("glrt-", Kind::GitLabRunnerToken, URL64, 20, true),
        ("glrtr-", Kind::GitLabRunnerToken, URL64, 20, true),
        ("glcbt-", Kind::GitLabJobToken, URL64, 20, true),
        ("glptt-", Kind::GitLabTriggerToken, URL64, 20, true),
        ("glft-", Kind::GitLabFeedToken, URL64, 20, true),
        ("glimt-", Kind::GitLabIncomingMailToken, URL64, 20, true),
        ("glagent-", Kind::GitLabAgentToken, URL64, 20, true),
        ("glsoat-", Kind::GitLabScimToken, URL64, 20, true),
        ("glffct-", Kind::GitLabFeatureFlagToken, URL64, 20, true),
        ("npm_", Kind::NpmAccessToken, ALNUM, 36, false),
        ("pypi-AgEIcHlwaS5vcmc", Kind::PyPiApiToken, URL64, 99, true),
        ("sk_live_", Kind::StripeLiveKey, ALNUM, 20, true),
        ("rk_live_", Kind::StripeLiveKey, ALNUM, 20, true),
        ("sk_test_", Kind::StripeTestKey, ALNUM, 20, true),
        ("rk_test_", Kind::StripeTestKey, ALNUM, 20, true),
        ("AKIA", Kind::AwsAccessKeyId, BASE32, 16, false),
        ("ASIA", Kind::AwsTemporaryAccessKeyId, BASE32, 16, false),
        ("AIza", Kind::GoogleApiKey, URL64, 35, false),
        ("sk-ant-api03-", Kind::AnthropicApiKey, URL64, 93, false),
        ("sk-ant-admin01-", Kind::AnthropicAdminKey, URL64, 93, false),
        ("hf_", Kind::HuggingFaceToken, ALNUM, 34, false),
        ("hf_", Kind::HuggingFaceToken, LETTERS, 34, false),
        ("dop_v1_", Kind::DigitalOceanToken, HEX, 64, false),
        ("doo_v1_", Kind::DigitalOceanToken, HEX, 64, false),
        ("dor_v1_", Kind::DigitalOceanToken, HEX, 64, false),
        ("SG.", Kind::SendGridApiKey, URL64, 22, false),
    ];
    for (prefix, kind, alphabet, fewest, longer) in forms {
        // Anthropic's keys end with `AA`, and SendGrid's have a second part.
        let ending = match kind {
            Kind::AnthropicApiKey | Kind::AnthropicAdminKey => "AA".to_owned(),
            Kind::SendGridApiKey => format!(".{}", chars("second", URL64, 43)),
            _ => String::new(),
        };
        let token =
            |len: usize| run_of(prefix, &format!("{prefix} {len}"), alphabet, len) + &ending;
        assert!(
            found(&token(fewest - 1)).is_empty(),
            "{prefix} {}",
            fewest - 1
        );
        assert!(whole(kind, &token(fewest)), "{prefix} {fewest}");
        assert_eq!(
            whole(kind, &token(fewest + 1)),
            longer,
            "{prefix} {}",
            fewest + 1
        );
        assert_eq!(whole(kind, &token(fewest + 300)), longer, "{prefix} longer");
    }
}

#[test]
fn a_character_out_of_its_alphabet_breaks_a_run() {
    let broken = [
        format!("ghp_{}-{}", chars("a", ALNUM, 20), chars("b", ALNUM, 16)),
        format!("ghp_{}_{}", chars("a", ALNUM, 20), chars("b", ALNUM, 16)),
        format!(
            "github_pat_{}-{}",
            chars("a", ALNUM, 40),
            chars("b", ALNUM, 42)
        ),
        format!("npm_{}_{}", chars("a", ALNUM, 18), chars("b", ALNUM, 17)),
        format!("dop_v1_{}", chars("a", b"0123456789ABCDEF", 64)),
        format!("dop_v1_{}g", chars("a", HEX, 63)),
        format!("AKIA{}1", chars("a", BASE32, 15)),
        format!("AKIA{}8", chars("a", BASE32, 15)),
        format!("AKIA{}a", chars("a", BASE32, 15)),
        format!("hf_{}_", chars("a", ALNUM, 33)),
        format!("AIza{}.", chars("a", URL64, 34)),
        format!(
            "sk_live_{}-{}",
            chars("a", ALNUM, 10),
            chars("b", ALNUM, 10)
        ),
    ];
    for text in broken {
        assert!(found(&text).is_empty(), "{text}");
    }
}

#[test]
fn placeholders_are_not_tokens() {
    let sequence = |len: usize| -> String {
        "abcdefghijklmnopqrstuvwxyz0123456789"
            .chars()
            .cycle()
            .take(len)
            .collect()
    };
    let forms = [
        ("ghp_", 36),
        ("github_pat_", 82),
        ("npm_", 36),
        ("sk_live_", 24),
        ("AIza", 35),
        ("hf_", 34),
        ("glpat-", 20),
        ("dop_v1_", 64),
        ("pypi-AgEIcHlwaS5vcmc", 99),
    ];
    for (prefix, len) in forms {
        for fill in [
            "x",
            "X",
            "0",
            "a",
            "ab",
            "abc12",
            "secretkeyhere",
            "SECRETKEYHERE",
        ] {
            let text = format!("{prefix}{}", fill.repeat(len).get(..len).unwrap());
            assert!(found(&text).is_empty(), "{text}");
        }
        let text = format!("{prefix}{}", sequence(len));
        assert!(found(&text).is_empty(), "{text}");
        let digits: String = "0123456789".chars().cycle().take(len).collect();
        assert!(found(&format!("{prefix}{digits}")).is_empty(), "{prefix}");
    }
    let random = chars("random", URL64, 22);
    let texts = [
        format!("AKIA{}", "X".repeat(16)),
        format!("AKIA{}", "ABCDEFGHIJKLMNOP"),
        format!(
            "xoxb-{}-{}-{}",
            number("t", 12),
            number("b", 13),
            "x".repeat(24)
        ),
        format!(
            "xoxb-{}-{}-{}",
            number("t", 12),
            number("b", 13),
            sequence(24)
        ),
        format!("sk-{}T3BlbkFJ{}", "x".repeat(20), "x".repeat(20)),
        format!(
            "sk-{}T3BlbkFJ{}",
            chars("before", ALNUM, 20),
            "x".repeat(20)
        ),
        format!("sk-{}T3BlbkFJ{}", "x".repeat(20), chars("after", ALNUM, 20)),
        format!("sk-ant-api03-{}AA", "x".repeat(93)),
        format!("SG.{}.{}", "x".repeat(22), "x".repeat(43)),
        format!("SG.{random}.{}", "x".repeat(43)),
        format!("SG.{}.{}", "x".repeat(22), chars("second", URL64, 43)),
        format!("{}:A{}", number("bot", 9), "x".repeat(34)),
        format!(
            "ghs_{}_{}",
            number("app", 7),
            vec!["x".repeat(12); 3].join(".")
        ),
        format!(
            "{}.{}.{}",
            made_discord("id", 18, 27).get(..24).unwrap(),
            "x".repeat(6),
            "x".repeat(27)
        ),
    ];
    for text in texts {
        assert!(found(&text).is_empty(), "{text}");
    }
}

#[test]
fn a_placeholder_repeats_counts_up_or_is_written_in_words() {
    // Five distinct characters, and six; none followed by the next in ASCII order.
    assert!(patterned(b"acegiacegiacegiacegi"));
    assert!(!patterned(b"acegikacegikacegikac"));
    // Ten of twenty pairs count up, and nine.
    assert!(patterned(b"abdeghjkmnpqstvwyzABD"));
    assert!(!patterned(b"abdeghjkmnpqstvwyzACE"));
    assert!(patterned(b""));
    assert!(patterned(b"a"));
    // Letters of one case and no digit are words; a digit or letters of both cases are not.
    for words in [
        &b"your_token_here"[..],
        b"YOUR-SECRET-KEY",
        b"yourstripesecretkeyhere",
        b"-_-_",
    ] {
        assert!(worded(words), "{words:?}");
    }
    for random in [
        &b"your_token_here1"[..],
        b"Your_token_here",
        b"YOURSECRETKEy",
        b"0",
    ] {
        assert!(!worded(random), "{random:?}");
    }
    // Either test makes a placeholder.
    assert!(placeholder(b"aB1aB1aB1aB1aB1aB1"));
    assert!(placeholder(b"acegikacegikacegikac"));
    assert!(!placeholder(b"acegikacegikacegikaC"));
}

#[test]
fn aws_key_ids_need_no_digit() {
    let capitals = chars("capitals", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ", AWS);
    assert!(worded(capitals.as_bytes()));
    assert!(whole(Kind::AwsAccessKeyId, &format!("AKIA{capitals}")));
    assert!(whole(
        Kind::AwsTemporaryAccessKeyId,
        &format!("ASIA{capitals}")
    ));
}

#[test]
fn aws_example_key_ids_are_not_reported() {
    assert!(found("aws_access_key_id = AKIAIOSFODNN7EXAMPLE").is_empty());
    assert!(found(&format!("ASIA{}EXAMPLE", chars("example", BASE32, 9))).is_empty());
    assert!(whole(
        Kind::AwsAccessKeyId,
        &format!("AKIA{}EXAMPLF", chars("near", BASE32, 9))
    ));
    assert!(whole(
        Kind::AwsAccessKeyId,
        &format!("AKIA{}XAMPLE", chars("near", BASE32, 10))
    ));
}

#[test]
fn crc32_is_the_one_zlib_computes() {
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(
        crc32(b"The quick brown fox jumps over the lazy dog"),
        0x414F_A339
    );
    for len in 0..64 {
        let bytes = filler("crc", len);
        assert_eq!(crc32(&bytes), table_crc32(&bytes), "{len}");
    }
}

#[test]
fn base36_reads_gitlabs_digits() {
    assert_eq!(base36(b""), Some(0));
    assert_eq!(base36(b"0000000"), Some(0));
    assert_eq!(base36(b"a"), Some(10));
    assert_eq!(base36(b"z"), Some(35));
    assert_eq!(base36(b"10"), Some(36));
    assert_eq!(base36(b"1z141z3"), Some(u64::from(u32::MAX)));
    assert_eq!(base36(b"zzzzzzzzzzzz"), Some(36_u64.pow(12) - 1));
    assert_eq!(base36(b"zzzzzzzzzzzzz"), None);
    assert_eq!(base36(b"A"), None);
    assert_eq!(base36(b"-"), None);
}

#[test]
fn a_routable_gitlab_token_must_end_with_its_checksum() {
    let mut padded = 0;
    for label in 0..64 {
        for versioned in [true, false] {
            let token = routable("glpat-", &format!("checksum {label}"), versioned);
            assert!(whole(Kind::GitLabAccessToken, &token), "{token}");
            padded += usize::from(token.as_bytes()[token.len() - 7] == b'0');
        }
    }
    // About half the checksums take fewer than seven digits and start with zeros.
    assert!((16..112).contains(&padded), "{padded}");
    let token = routable("glpat-", "changed", true);
    let dots: Vec<usize> = token.match_indices('.').map(|(at, _)| at).collect();
    for (at, c) in token.char_indices().skip("glpat-".len()) {
        if c == '.' {
            continue;
        }
        let class: &[u8] = if at < dots[0] { URL64 } else { BASE36 };
        for &other in class
            .iter()
            .filter(|&&other| char::from(other) != c)
            .take(3)
        {
            let mut changed = token.clone().into_bytes();
            changed[at] = other;
            let changed = String::from_utf8(changed).unwrap();
            assert!(found(&changed).is_empty(), "{changed}");
        }
    }
}

#[test]
fn a_routable_gitlab_token_has_the_parts_of_its_form() {
    let payload = |len: usize| format!("glpat-{}", chars("payload", URL64, len));
    assert!(found(&with_checksum(&format!("{}.01.0q", payload(26)))).is_empty());
    assert!(whole(
        Kind::GitLabAccessToken,
        &with_checksum(&format!("{}.01.0r", payload(27)))
    ));
    assert!(whole(
        Kind::GitLabAccessToken,
        &with_checksum(&format!("{}.0r", payload(27)))
    ));
    assert!(whole(
        Kind::GitLabAccessToken,
        &with_checksum(&format!("{}.zz.0r", payload(27)))
    ));
    // A tail of another shape is no checksum: the base64url before it is a token of the classic
    // form, and the tail is not part of it.
    for tail in [
        ".1.0r", ".001.0r", ".01.r", ".01.0rr", ".0R", ".01-0r", "..0r",
    ] {
        let token = with_checksum(&format!("{}{tail}", payload(27)));
        assert_eq!(
            found(&token),
            [(Kind::GitLabAccessToken, payload(27).as_str())],
            "{token}"
        );
    }
    // The checksum covers the prefix too.
    let token = routable("glpat-", "prefix", true);
    assert!(found(&token.replacen("glpat-", "gldt-", 1)).is_empty());
    assert!(
        found(&token[..token.len() - 1])
            .iter()
            .all(|&(_, found)| found.len() < token.len() - 1)
    );
}

#[test]
fn github_installation_tokens_take_both_forms() {
    let jwt = |lens: [usize; 3]| made_stateless("jwt", lens);
    assert!(whole(Kind::GitHubInstallationToken, &jwt([11, 11, 12])));
    assert!(found(&jwt([11, 11, 11])).is_empty());
    assert!(whole(Kind::GitHubInstallationToken, &jwt([1, 1, 32])));
    let parts = chars("parts", URL64, 40);
    for text in [
        format!("ghs__{parts}.{parts}.{parts}"),
        format!("ghs_1234567.{parts}.{parts}.{parts}"),
        format!("ghs_1234567_{parts}.{parts}"),
        format!("ghs_1234567_{parts}..{parts}"),
        format!("ghs_1234567_.{parts}.{parts}"),
        format!("ghs_1234567_{parts}.{parts}."),
        format!("ghs_12a4567_{parts}.{parts}.{parts}"),
    ] {
        assert!(not_whole(&text), "{text}");
    }
    let classic = format!("ghs_{}", chars("classic", ALNUM, 36));
    assert!(whole(Kind::GitHubInstallationToken, &classic));
}

#[test]
fn fine_grained_github_tokens_hold_underscores() {
    let token = format!(
        "github_pat_{}_{}",
        chars("one", ALNUM, 22),
        chars("two", ALNUM, 59)
    );
    assert!(whole(Kind::GitHubFineGrainedToken, &token));
    assert!(not_whole(&format!("{token}-")));
    assert!(
        found(&format!(
            "github_pat_{}_{}",
            chars("one", ALNUM, 22),
            chars("two", ALNUM, 58)
        ))
        .is_empty()
    );
}

#[test]
fn slack_tokens_are_groups_whose_last_is_random() {
    let team = number("team", 12);
    let bot = number("bot", 13);
    let random = |len: usize| chars("slack", ALNUM, len);
    assert!(whole(
        Kind::SlackBotToken,
        &format!("xoxb-{team}-{bot}-{}", random(18))
    ));
    assert!(found(&format!("xoxb-{team}-{bot}-{}", random(17))).is_empty());
    assert!(whole(
        Kind::SlackBotToken,
        &format!("xoxb-{team}-{}", random(18))
    ));
    for text in [
        format!("xoxb-{}", number("one group", 24)),
        format!("xoxb-{team}a-{bot}-{}", random(24)),
        format!("xoxb-a{team}-{bot}-{}", random(24)),
        format!("xoxb--{team}-{bot}-{}", random(24)),
        format!("xoxb-{team}--{bot}-{}", random(24)),
        format!("xoxb-{team}-{bot}-{}-", random(24)),
        format!("xoxb-{team}-{bot}-{}_", random(24)),
        format!("xoxb-{team}_{bot}-{}", random(24)),
    ] {
        assert!(not_whole(&text), "{text}");
    }
    // Only the first group must be digits.
    let middle = chars("middle", ALNUM, 10);
    assert!(whole(
        Kind::SlackAppToken,
        &format!("xapp-1-{middle}-{bot}-{}", random(64))
    ));
}

#[test]
fn openai_keys_hold_their_marker_among_enough_characters() {
    let side = |label: &str, len: usize| chars(label, URL64, len);
    let key = |before: usize, after: usize| {
        format!(
            "sk-{}T3BlbkFJ{}",
            side("before", before),
            side("after", after)
        )
    };
    assert!(whole(Kind::OpenAiApiKey, &key(20, 20)));
    assert!(found(&key(19, 20)).is_empty());
    assert!(found(&key(20, 19)).is_empty());
    assert!(found(&format!("sk-{}", side("no marker", 48))).is_empty());
    // The marker counts where enough characters stand on either side of it.
    let marker = "T3BlbkFJ";
    let twice = format!("sk-{marker}{}{marker}{}", side("one", 20), side("two", 20));
    assert!(whole(Kind::OpenAiApiKey, &twice));
    let early = format!("sk-{}T3BlbkFJ{}T3BlbkFJ", side("one", 19), side("two", 20));
    assert!(found(&early).is_empty());
    // An Anthropic key that holds the marker is still Anthropic's.
    let anthropic = format!("sk-ant-api03-{}T3BlbkFJ{}AA", side("a", 40), side("b", 45));
    assert!(whole(Kind::AnthropicApiKey, &anthropic));
}

#[test]
fn anthropic_keys_end_with_aa() {
    let body = chars("anthropic", URL64, 93);
    assert!(whole(
        Kind::AnthropicApiKey,
        &format!("sk-ant-api03-{body}AA")
    ));
    assert!(found(&format!("sk-ant-api03-{body}AB")).is_empty());
    assert!(found(&format!("sk-ant-api03-{body}BA")).is_empty());
    assert!(whole(
        Kind::AnthropicAdminKey,
        &format!("sk-ant-admin01-{body}AA")
    ));
    assert!(found(&format!("sk-ant-admin02-{body}AA")).is_empty());
}

#[test]
fn sendgrid_keys_have_two_parts() {
    let first = chars("first", URL64, 22);
    let second = chars("second", URL64, 43);
    assert!(whole(Kind::SendGridApiKey, &format!("SG.{first}.{second}")));
    for text in [
        format!("SG.{first}{second}"),
        format!("SG.{first}-{second}"),
        format!("SG.{first}.{}", chars("second", URL64, 42)),
        format!("SG.{first}.{}", chars("second", URL64, 44)),
        format!("SG.{}.{second}", chars("first", URL64, 21)),
        format!("SG.{}.{second}", chars("first", URL64, 23)),
    ] {
        assert!(found(&text).is_empty(), "{text}");
    }
}

#[test]
fn pypi_tokens_are_macaroons_that_name_pypi() {
    let token = pypi("pypi", &[]);
    // A macaroon that names pypi.org and holds an identifier of 36 characters starts so.
    assert!(token.starts_with("pypi-AgEIcHlwaS5vcmcCJ"), "{token}");
    assert_eq!(token.len(), "pypi-".len() + 114);
    assert!(whole(Kind::PyPiApiToken, &token));
    assert!(found(&token[..token.len() - 1]).is_empty());
    let test_index = token.replacen("AgEIcHlwaS5vcmc", "AgENdGVzdC5weXBpLm9yZw", 1);
    assert!(found(&test_index).is_empty());
}

#[test]
fn discord_tokens_hold_an_id_of_digits() {
    for digits in [17, 18, 19] {
        assert!(whole(Kind::DiscordToken, &made_discord("ids", digits, 27)));
        assert!(whole(Kind::DiscordToken, &made_discord("ids", digits, 60)));
        assert!(found(&made_discord("ids", digits, 26)).is_empty());
    }
    for digits in [16, 20] {
        assert!(
            found(&made_discord("ids", digits, 38)).is_empty(),
            "{digits}"
        );
    }
    let rest = format!(".{}.{}", chars("time", URL64, 6), chars("mac", URL64, 38));
    let id = |digits: &str| base64(digits.as_bytes()).trim_end_matches('=').to_owned();
    let zero = format!("0{}", chars("zero", DIGITS, 17));
    let letter = format!("{}a", number("letter", 17));
    let space = format!("{} ", number("space", 17));
    for text in [
        format!("{}{rest}", id(&zero)),
        format!("{}{rest}", id(&letter)),
        format!("{}{rest}", id(&space)),
        format!("{}A{rest}", id(&number("long", 18))),
        format!(
            "{}.{}.{}",
            id(&number("time", 18)),
            chars("time", URL64, 5),
            chars("mac", URL64, 38)
        ),
        format!(
            "{}.{}.{}",
            id(&number("time", 18)),
            chars("time", URL64, 7),
            chars("mac", URL64, 38)
        ),
        format!(
            "{}-{}.{}",
            id(&number("dot", 18)),
            chars("time", URL64, 6),
            chars("mac", URL64, 38)
        ),
        format!(
            "{}.{}-{}",
            id(&number("dot", 18)),
            chars("time", URL64, 6),
            chars("mac", URL64, 38)
        ),
        format!("a.{}", made_discord("after a dot", 18, 38)),
    ] {
        assert!(
            not_whole(&text)
                && found(&text)
                    .iter()
                    .all(|&(kind, _)| kind != Kind::DiscordToken),
            "{text}"
        );
    }
}

#[test]
fn telegram_tokens_follow_their_bot_id() {
    for digits in [8, 9, 10] {
        assert!(whole(Kind::TelegramBotToken, &made_telegram("ids", digits)));
    }
    for digits in [7, 11] {
        assert!(found(&made_telegram("ids", digits)).is_empty(), "{digits}");
    }
    let secret = chars("secret", URL64, 34);
    let id = number("bot", 9);
    for text in [
        format!("0{}:A{secret}", chars("zero", DIGITS, 8)),
        format!("{id}:B{secret}"),
        format!("{id}:A{}", chars("secret", URL64, 33)),
        format!("{id}:A{}", chars("secret", URL64, 35)),
        format!("{id};A{secret}"),
        format!("{id}a:A{secret}"),
    ] {
        assert!(found(&text).is_empty(), "{text}");
    }
    let token = made_telegram("api", 10);
    let address = format!("https://api.telegram.org/bot{token}/getMe");
    assert_eq!(found(&address), [(Kind::TelegramBotToken, token.as_str())]);
    for before in ["xbot", "bot", "/Bot", "/bots"] {
        let text = format!("{before}{token}");
        assert!(found(&text).is_empty(), "{text}");
    }
}

/// Prose, code and configuration that name tokens without holding one. The example key of AWS's
/// documentation is the provider's own; [`shaped_placeholders`] makes the rest at test time.
const NO_TOKEN: &str = "\
GitHub tokens start with ghp_, gho_, ghu_, ghs_ or ghr_, and fine-grained ones with github_pat_.
GITHUB_TOKEN=ghp_<your-token>
GITLAB_TOKEN=glpat-<your-token>
password = pypi-AgEIcHlwaS5vcmc...
SLACK_BOT_TOKEN=xoxb-your-bot-token
STRIPE_SECRET_KEY=sk_live_...
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
OPENAI_API_KEY=sk-proj-...
ANTHROPIC_API_KEY=sk-ant-api03-...
DISCORD_TOKEN=your-token-here
const sk = require('./sk-helpers'); task-sk-runner; disk-space; risk_live_data; npm_config_cache
Hashes 0123456789abcdef0123456789abcdef01234567 and
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, UUID
123e4567-e89b-12d3-a456-426614174000, JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl
Times 2024-01-01T12:00:00Z, 12:34:56, 20240101:120000, ratio 16:9, port 127.0.0.1:8080.
";

/// Configuration that holds placeholders in the shapes of tokens: characters that repeat or count
/// up, and words. The lines are made at test time, as CLAUDE.md asks of token-shaped fixtures, so
/// that the repository holds no text that a secret scanner reads as a token.
fn shaped_placeholders() -> String {
    let x = |len: usize| "x".repeat(len);
    let zeros = |len: usize| "0".repeat(len);
    [
        format!("GITHUB_TOKEN=ghp_{}", x(36)),
        format!(
            "GITLAB_TOKEN=glpat-{} or glpat-{}",
            x(20),
            "your_gitlab_access_token"
        ),
        format!("NPM_TOKEN=npm_{}", "X".repeat(36)),
        format!(
            "SLACK_BOT_TOKEN=xoxb-{}-{}-{}",
            "123456789012", "1234567890123", "abcdefghijklmnopqrstuvwx"
        ),
        format!(
            "SLACK_BOT_TOKEN=xoxb-{}-{}-{}",
            zeros(12),
            zeros(13),
            "yourbottokengoeshere"
        ),
        format!(
            "STRIPE_SECRET_KEY=sk_test_{} or sk_test_{} or sk_live_{}",
            zeros(25),
            "yourstripesecretkeyhere",
            "YOURSECRETKEYGOESHERE"
        ),
        format!("GOOGLE_API_KEY=AIzaSy{}", "X".repeat(33)),
        format!("OPENAI_API_KEY=sk-{}T3BlbkFJ{}", x(20), x(20)),
        format!(
            "HF_TOKEN=hf_{} or hf_{}",
            x(34),
            "yourhuggingfaceaccesstokengoeshere"
        ),
        format!("SENDGRID_API_KEY=SG.{}.{}", x(22), x(43)),
        format!("DIGITALOCEAN_TOKEN=dop_v1_{}", zeros(64)),
        format!("TELEGRAM_TOKEN=123456789:AA{}", x(33)),
    ]
    .join("\n")
}

#[test]
fn prose_and_placeholders_hold_no_token() {
    assert_eq!(found(NO_TOKEN), []);
    assert_eq!(found(&shaped_placeholders()), []);
}

#[test]
fn the_repository_documents_and_sources_hold_no_token() {
    for (name, text) in [
        (
            "THREAT_MODEL.md",
            include_str!("../../../../THREAT_MODEL.md"),
        ),
        ("CLAUDE.md", include_str!("../../../../CLAUDE.md")),
        ("tokens.rs", include_str!("../tokens.rs")),
        ("testing.rs", include_str!("testing.rs")),
        ("tests.rs", include_str!("tests.rs")),
    ] {
        assert_eq!(found(text), [], "{name}");
    }
}

#[test]
fn a_finding_holds_no_character_of_the_token() {
    for (_, token) in every("no character") {
        let shown = format!("{:?}", find(&token));
        let characters: Vec<char> = token.chars().collect();
        for window in characters.windows(8) {
            let window: String = window.iter().collect();
            assert!(!shown.contains(&window), "{token}: {window}");
        }
    }
}

/// Checks that `tokens` are well formed for `text`: tokens in order without overlap, at the
/// positions of their ends, each found alone as it was found in the text.
fn assert_well_formed(text: &str, tokens: &[Token]) {
    let mut previous = 0;
    for token in tokens {
        let location = token.location;
        assert!(previous <= location.start && location.start < location.end);
        assert!(location.end <= text.len());
        previous = location.end;
        let alone = &text[location.start..location.end];
        assert!(alone.is_ascii());
        assert_eq!(found(alone), [(token.kind, alone)]);
        assert_eq!(location.first, position_at(text, location.start));
        assert_eq!(location.last, position_at(text, location.end - 1));
    }
}

proptest! {
    #[test]
    fn any_text_gives_well_formed_findings(text in "\\PC*") {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn pieces_of_tokens_give_well_formed_findings(
        text in concat!(
            "(ghp_|github_pat_|glpat-|gldt-|npm_|pypi-AgEIcHlwaS5vcmc|xoxb-|xoxe.xoxp-|sk_live_",
            "|AKIA|AIza|sk-|sk-ant-api03-|T3BlbkFJ|AA|hf_|SG.|dop_v1_|/bot|\\\\[nrt]|[MNO]",
            "|[A-Za-z0-9]{1,40}|[A-Za-z0-9_-]{1,40}|[0-9]{1,12}|[0-9a-z]{2,9}|[.:\\- _\"\n]){0,48}",
        ),
    ) {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn a_token_among_any_text_is_found_where_it_is(
        label in "[a-z]{1,8}",
        choice in any::<Index>(),
        before in "\\PC{0,40}",
        open in proptest::sample::select(vec![" ", "\n", "\t", "\"", "(", "="]),
        close in proptest::sample::select(vec![" ", "\n", "\t", "\"", ")", ";"]),
        after in "\\PC{0,40}",
    ) {
        let tokens = every(&label);
        let (kind, token) = &tokens[choice.index(tokens.len())];
        let text = format!("{before}{open}{token}{close}{after}");
        let start = before.len() + open.len();
        let found = find(&text);
        let at_its_place = found.iter().any(|found| {
            found.kind == *kind
                && found.location.start == start
                && found.location.end == start + token.len()
        });
        prop_assert!(at_its_place);
        assert_well_formed(&text, &found);
    }

    #[test]
    fn a_character_changed_in_a_routable_token_loses_it(
        label in "[a-z]{1,8}",
        versioned in any::<bool>(),
        at in any::<Index>(),
        other in any::<Index>(),
    ) {
        let token = routable("glpat-", &label, versioned);
        let payload_end = token.find('.').unwrap();
        let at = "glpat-".len() + at.index(token.len() - "glpat-".len());
        let class = if at < payload_end { URL64 } else { BASE36 };
        prop_assume!(token.as_bytes()[at] != b'.');
        let replacement = class[other.index(class.len())];
        prop_assume!(replacement != token.as_bytes()[at]);
        let mut changed = token.into_bytes();
        changed[at] = replacement;
        let changed = String::from_utf8(changed).unwrap();
        prop_assert!(found(&changed).is_empty());
    }

    #[test]
    fn a_random_part_is_no_placeholder(extra in 0_usize..180, label in "[a-z]{1,8}") {
        // From the shortest random part that each alphabet makes in a form on.
        for (alphabet, shortest) in [(ALNUM, 18), (URL64, 20), (LETTERS, 34), (HEX, 32)] {
            let part = chars(&label, alphabet, shortest + extra);
            prop_assert!(!placeholder(part.as_bytes()));
        }
        prop_assert!(!patterned(chars(&label, BASE32, AWS + extra).as_bytes()));
    }
}

#[test]
fn base64url_is_base64_with_urls_characters() {
    assert_eq!(base64url(&[0xFB, 0xFF]), "-_8");
    assert_eq!(base64url(b"pypi.org"), "cHlwaS5vcmc");
}
