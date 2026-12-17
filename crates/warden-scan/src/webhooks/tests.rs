//! UT-DET-webhook and PT-DET-webhook (`THREAT_MODEL.md` T13 and T27): webhook URLs made at test
//! time in every form are found with their kind and their exact location, alone and where files
//! keep them; a URL whose scheme, address, path, IDs or secret are not those of its form gives
//! nothing, nor does a placeholder or a URL that follows a word; prose and this repository hold no
//! webhook URL; findings never hold a character of a secret; and any text gives well-formed
//! findings.

use proptest::prelude::*;
use proptest::sample::Index;

use super::testing::{CAPITALS, discord as made_discord, every, slack_incoming, slack_workflow};
use super::*;
use crate::testing::position_at;
use crate::tokens::testing::{ALNUM, HEX, chars, number};

/// The webhook URLs `text` holds, as (kind, text of the URL).
fn found(text: &str) -> Vec<(Kind, &str)> {
    find(text)
        .iter()
        .map(|webhook| {
            (
                webhook.kind,
                &text[webhook.location.start..webhook.location.end],
            )
        })
        .collect()
}

/// Whether `url`, with nothing around it, is found whole as a URL of `kind`. A URL found in part,
/// or of another kind, fails the test.
fn whole(kind: Kind, url: &str) -> bool {
    let webhooks = found(url);
    assert!(
        webhooks.is_empty() || webhooks == [(kind, url)],
        "{url}: {webhooks:?}"
    );
    !webhooks.is_empty()
}

/// The place of `kind` in the list of kinds. The match lists every kind, so a kind added to
/// [`Kind`] fails to compile here until the tests make URLs of it.
const fn index(kind: Kind) -> usize {
    match kind {
        Kind::DiscordWebhook => 0,
        Kind::SlackIncomingWebhook => 1,
        Kind::SlackWorkflowWebhook => 2,
    }
}

#[test]
fn every_kind_has_urls_made_for_it() {
    let mut made = [false; 3];
    for (kind, _) in every("kinds") {
        made[index(kind)] = true;
    }
    assert_eq!(made, [true; 3]);
}

#[test]
fn every_form_is_found_alone() {
    for (kind, url) in every("alone") {
        assert!(whole(kind, &url), "{url}");
    }
}

/// Texts that keep a webhook URL where `{}` is.
const HOLDERS: [&str; 21] = [
    "{}",
    "WEBHOOK_URL={}\n",
    "WEBHOOK_URL=\"{}\"\r\n",
    "{\"webhook\": \"{}\", \"other\": 1}",
    "webhook_url: {}\n",
    "export WEBHOOK='{}'\n",
    "curl -X POST -H 'Content-Type: application/json' -d @body.json {}\n",
    "requests.post(\"{}\", json=payload)",
    "[the webhook]({})",
    "<{}>",
    "({})",
    "Use `{}` here.",
    "{}/slack",
    "{}/github",
    "{}?wait=true",
    "{}/messages/1234",
    "The URL is {}.",
    "\"first\\n{}\\nlast\"",
    "a\tb\t{}\tc",
    "é ü {} ñ",
    "line one\nline two {}\nline three",
];

#[test]
fn every_form_is_found_where_files_keep_it() {
    for (kind, url) in every("held") {
        for holder in HOLDERS {
            let text = holder.replacen("{}", &url, 1);
            let start = holder.find("{}").unwrap();
            assert_eq!(found(&text), [(kind, url.as_str())], "{text}");
            assert_eq!(find(&text)[0].location.start, start, "{text}");
        }
    }
}

#[test]
fn a_finding_gives_the_place_of_its_url() {
    let mut text = String::from("é\r\n");
    let mut expected = Vec::new();
    for (place, (kind, url)) in every("place").into_iter().enumerate() {
        text.push_str(["\n", "\r\n", "\r", " \t", " é "][place % 5]);
        expected.push((kind, text.len(), text.len() + url.len()));
        text.push_str(&url);
    }
    let webhooks = find(&text);
    assert_eq!(webhooks.len(), expected.len());
    for (webhook, (kind, start, end)) in webhooks.iter().zip(expected) {
        assert_eq!(webhook.kind, kind);
        assert_eq!(webhook.location.start, start);
        assert_eq!(webhook.location.end, end);
        assert_eq!(webhook.location.first, position_at(&text, start));
        assert_eq!(webhook.location.last, position_at(&text, end - 1));
    }
}

#[test]
fn a_url_that_follows_a_word_is_not_found() {
    for (kind, url) in every("edges") {
        for c in ['x', 'Z', '0', '7', '_', '-'] {
            let text = format!("{c}{url}");
            assert!(found(&text).is_empty(), "{text}");
        }
        for escape in ["\\n", "\\r", "\\t"] {
            let text = format!("\"a{escape}{url}\"");
            assert_eq!(found(&text), [(kind, url.as_str())], "{text}");
        }
    }
}

#[test]
fn a_slack_secret_stands_apart() {
    let url = slack_incoming("apart", 10, 25);
    assert!(whole(Kind::SlackIncomingWebhook, &url));
    for c in ['x', 'Z', '0', '_', '-'] {
        let text = format!("{url}{c}");
        assert!(found(&text).is_empty(), "{text}");
    }
    for c in ['/', '?', '.', '"', ' '] {
        let text = format!("{url}{c}");
        assert_eq!(found(&text), [(Kind::SlackIncomingWebhook, url.as_str())]);
    }
}

#[test]
fn discord_webhooks_take_its_hosts_and_api_versions() {
    for host in [
        "discord.com",
        "discordapp.com",
        "canary.discord.com",
        "ptb.discord.com",
        "canary.discordapp.com",
        "ptb.discordapp.com",
    ] {
        for version in ["", "v6/", "v10/"] {
            let url = made_discord(&format!("{host} {version}"), host, version, 18, 68);
            assert!(whole(Kind::DiscordWebhook, &url), "{url}");
        }
    }
    for host in [
        "Discord.com",
        "discord.gg",
        "discord.co",
        "cdn.discordapp.com",
        "alpha.discord.com",
        "discord.com.example.com",
        "example.com/discord.com",
    ] {
        let url = made_discord(host, host, "", 18, 68);
        assert!(found(&url).is_empty(), "{url}");
    }
    for version in ["v/", "10/", "vv10/", "v10", "V10/", "v10//"] {
        let url = made_discord(version, "discord.com", version, 18, 68);
        assert!(found(&url).is_empty(), "{url}");
    }
    let url = made_discord("scheme", "discord.com", "", 18, 68);
    let http = url.replacen("https://", "http://", 1);
    assert!(whole(Kind::DiscordWebhook, &http), "{http}");
    for scheme in [
        "HTTPS://", "Http://", "https:/", "https//", "http:", "ftp://", "ws://", "",
    ] {
        let text = url.replacen("https://", scheme, 1);
        assert!(found(&text).is_empty(), "{text}");
    }
    for path in [
        "webhook/",
        "Webhooks/",
        "channels/",
        "webhooks//",
        "webhooks",
    ] {
        let text = url.replacen("webhooks/", path, 1);
        assert!(found(&text).is_empty(), "{text}");
    }
    let text = url.replacen("/api/", "/", 1);
    assert!(found(&text).is_empty(), "{text}");
}

#[test]
fn a_discord_webhook_has_an_id_and_a_token_of_their_lengths() {
    let url = |label: &str, digits: usize, len: usize| {
        made_discord(label, "discord.com", "", digits, len)
    };
    for digits in [17, 18, 19, 20] {
        assert!(whole(Kind::DiscordWebhook, &url("digits", digits, 68)));
    }
    for digits in [1, 16, 21] {
        assert!(found(&url("digits", digits, 68)).is_empty(), "{digits}");
    }
    // A URL without an ID.
    let full = url("none", 18, 68);
    let id = full.split('/').nth(5).unwrap();
    let none = full.replacen(&format!("/{id}/"), "//", 1);
    assert!(found(&none).is_empty(), "{none}");
    // An ID does not start with zero.
    let zero = url("zero", 18, 68).replacen("webhooks/", "webhooks/0", 1);
    assert!(found(&zero).is_empty(), "{zero}");
    for len in [68, 69, 200] {
        assert!(whole(Kind::DiscordWebhook, &url("token", 18, len)), "{len}");
    }
    for len in [0, 1, 67] {
        assert!(found(&url("token", 18, len)).is_empty(), "{len}");
    }
    // A token is base64url, whose characters include `_` and `-`.
    let signs = format!("{}-_-_-_-_", url("signs", 18, 60));
    assert!(whole(Kind::DiscordWebhook, &signs), "{signs}");
    // A character out of base64url ends the token.
    for c in ['.', '+', '/', '=', '%'] {
        let short = url("short", 18, 60);
        let text = format!("{short}{c}a1B2c3D4");
        assert!(found(&text).is_empty(), "{text}");
    }
}

#[test]
fn slack_webhooks_have_their_ids_and_a_secret_of_its_length() {
    for ids in [8, 10, 11] {
        let url = slack_incoming("ids", ids, 24);
        assert!(whole(Kind::SlackIncomingWebhook, &url), "{url}");
    }
    assert!(found(&slack_incoming("short ids", 7, 24)).is_empty());
    for len in [23, 24, 25] {
        assert!(whole(
            Kind::SlackIncomingWebhook,
            &slack_incoming("secret", 10, len)
        ));
        assert!(whole(
            Kind::SlackWorkflowWebhook,
            &slack_workflow("secret", 18, len)
        ));
    }
    for len in [0, 22, 26] {
        assert!(
            found(&slack_incoming("secret", 10, len)).is_empty(),
            "{len}"
        );
        assert!(
            found(&slack_workflow("secret", 18, len)).is_empty(),
            "{len}"
        );
    }
    for digits in [17, 18, 19] {
        let url = slack_workflow("number", digits, 24);
        assert!(whole(Kind::SlackWorkflowWebhook, &url), "{url}");
    }
    for digits in [1, 16, 20] {
        assert!(found(&slack_workflow("number", digits, 24)).is_empty());
    }
}

#[test]
fn a_slack_webhook_has_the_ids_of_its_path() {
    let incoming = slack_incoming("letters", 10, 24);
    let workflow = slack_workflow("letters", 18, 24);
    for (url, from, to) in [
        (&incoming, "services/T", "services/t"),
        (&incoming, "services/T", "services/B"),
        (&incoming, "/B", "/A"),
        (&incoming, "/B", "/b"),
        (&incoming, "services/", "workflows/"),
        (&workflow, "workflows/T", "workflows/A"),
        (&workflow, "/A", "/B"),
        (&workflow, "workflows/", "services/"),
        (&incoming, "hooks.slack.com", "hooks.Slack.com"),
        (&incoming, "hooks.slack.com", "slack.com"),
        (&incoming, "services/", "service/"),
    ] {
        let text = url.replacen(from, to, 1);
        assert!(found(&text).is_empty(), "{text}");
    }
    // A lowercase letter in an ID breaks it.
    let lower = format!(
        "https://hooks.slack.com/services/T{}a/B{}/{}",
        chars("lower team", CAPITALS, 9),
        chars("lower hook", CAPITALS, 10),
        chars("lower secret", ALNUM, 24)
    );
    assert!(found(&lower).is_empty(), "{lower}");
    // Slack's newer workflow triggers are not read (G28).
    let trigger = format!(
        "https://hooks.slack.com/triggers/T{}/{}/{}",
        chars("trigger team", CAPITALS, 10),
        number("trigger", 13),
        chars("trigger secret", HEX, 32)
    );
    assert!(found(&trigger).is_empty(), "{trigger}");
}

#[test]
fn placeholders_are_not_webhooks() {
    for fill in [
        "x",
        "X",
        "0",
        "ab",
        "abc12",
        "yourwebhooktokenhere",
        "YOURWEBHOOKTOKEN",
    ] {
        let token = &fill.repeat(68)[..68];
        let discord = format!(
            "https://discord.com/api/webhooks/{}/{token}",
            number("placeholder", 18)
        );
        assert!(found(&discord).is_empty(), "{discord}");
        let secret = &fill.repeat(24)[..24];
        let slack = format!(
            "https://hooks.slack.com/services/T{}/B{}/{secret}",
            chars("placeholder team", CAPITALS, 10),
            chars("placeholder hook", CAPITALS, 10)
        );
        assert!(found(&slack).is_empty(), "{slack}");
    }
    let counting: String = "abcdefghijklmnopqrstuvwxyz0123456789"
        .chars()
        .cycle()
        .take(68)
        .collect();
    let discord = format!(
        "https://discord.com/api/webhooks/{}/{counting}",
        number("counting", 18)
    );
    assert!(found(&discord).is_empty(), "{discord}");
}

/// Prose and configuration that name webhook URLs without holding one.
const NO_WEBHOOK: &str = "\
Discord runs a webhook at https://discord.com/api/webhooks/{webhook.id}/{webhook.token}.
Slack posts to https://hooks.slack.com/services/... and https://hooks.slack.com/workflows/...
Read https://discord.com/developers/docs/resources/webhook and https://api.slack.com/messaging.
GET https://discord.com/api/v10/channels/{channel.id}/messages
WEBHOOK_URL=<your webhook URL>
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/your-webhook-id/your-webhook-token
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
https://hooks.slack.com/ and http://discord.com/api/webhooks/ and https://discord.gg/invite
";

/// Webhook URLs whose IDs and secrets are placeholders, as documentation writes them. They are
/// made at test time, as CLAUDE.md asks of token-shaped fixtures, so that the repository holds no
/// text that a secret scanner reads as a webhook URL.
fn shaped_placeholders() -> String {
    [
        format!(
            "SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T{}/B{}/{}",
            "0".repeat(8),
            "0".repeat(8),
            "X".repeat(24)
        ),
        format!(
            "https://hooks.slack.com/workflows/T{}/A{}/{}/{}",
            "0".repeat(10),
            "0".repeat(10),
            "1".repeat(18),
            "x".repeat(24)
        ),
        format!(
            "DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/{}/{}",
            "1".repeat(18),
            "x".repeat(68)
        ),
    ]
    .join("\n")
}

#[test]
fn prose_and_placeholders_hold_no_webhook() {
    assert_eq!(found(NO_WEBHOOK), []);
    assert_eq!(found(&shaped_placeholders()), []);
}

#[test]
fn the_repository_documents_and_sources_hold_no_webhook() {
    for (name, text) in [
        (
            "THREAT_MODEL.md",
            include_str!("../../../../THREAT_MODEL.md"),
        ),
        ("CLAUDE.md", include_str!("../../../../CLAUDE.md")),
        ("webhooks.rs", include_str!("../webhooks.rs")),
        ("webhooks/testing.rs", include_str!("testing.rs")),
        ("webhooks/tests.rs", include_str!("tests.rs")),
    ] {
        assert_eq!(found(text), [], "{name}");
    }
}

#[test]
fn a_finding_holds_no_character_of_the_secret() {
    for (_, url) in every("no character") {
        let shown = format!("{:?}", find(&url));
        let secret: Vec<char> = url.rsplit('/').next().unwrap().chars().collect();
        for window in secret.windows(8) {
            let window: String = window.iter().collect();
            assert!(!shown.contains(&window), "{url}: {window}");
        }
    }
}

/// Checks that `webhooks` are well formed for `text`: URLs in order without overlap, at the
/// positions of their ends, each found alone as it was found in the text.
fn assert_well_formed(text: &str, webhooks: &[Webhook]) {
    let mut previous = 0;
    for webhook in webhooks {
        let location = webhook.location;
        assert!(previous <= location.start && location.start < location.end);
        assert!(location.end <= text.len());
        previous = location.end;
        let alone = &text[location.start..location.end];
        let scheme = SCHEMES
            .iter()
            .any(|scheme| alone.as_bytes().starts_with(scheme));
        assert!(alone.is_ascii() && scheme);
        assert_eq!(found(alone), [(webhook.kind, alone)]);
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
    fn pieces_of_urls_give_well_formed_findings(
        text in concat!(
            "(https://|http://|discord\\.com/api/|discordapp\\.com/api/|canary\\.|ptb\\.|v10/",
            "|webhooks/|hooks\\.slack\\.com/services/|hooks\\.slack\\.com/workflows/|T|B|A|/",
            "|[A-Z0-9]{1,12}|[0-9]{1,20}|[A-Za-z0-9_-]{1,70}|\\\\[nrt]|[ .:?=\"\n]){0,24}",
        ),
    ) {
        assert_well_formed(&text, &find(&text));
    }

    #[test]
    fn a_webhook_among_any_text_is_found_where_it_is(
        label in "[a-z]{1,8}",
        choice in any::<Index>(),
        before in "\\PC{0,40}",
        open in proptest::sample::select(vec![" ", "\n", "\t", "\"", "(", "=", "<"]),
        close in proptest::sample::select(vec![" ", "\n", "\t", "\"", ")", ";", "/", "?", ">"]),
        after in "\\PC{0,40}",
    ) {
        let urls = every(&label);
        let (kind, url) = &urls[choice.index(urls.len())];
        let text = format!("{before}{open}{url}{close}{after}");
        let start = before.len() + open.len();
        let webhooks = find(&text);
        let at_its_place = webhooks.iter().any(|webhook| {
            webhook.kind == *kind
                && webhook.location.start == start
                && webhook.location.end == start + url.len()
        });
        prop_assert!(at_its_place);
        assert_well_formed(&text, &webhooks);
    }
}
