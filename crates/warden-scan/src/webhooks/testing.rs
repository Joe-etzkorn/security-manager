//! Webhook URLs made at test time, in every form the detector reads. Their IDs and secrets come
//! from SHA-256 digests of a label, so no URL made of them is anyone's, and the repository holds
//! none: the source holds no URL whole, only the pieces that make one.

use super::Kind;
use crate::tokens::testing::{ALNUM, URL64, chars, number};

/// Capitals and digits, as Slack writes its IDs.
pub(crate) const CAPITALS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// A Discord webhook URL made from `label`: `host`, `version` (such as `v10/`, or nothing) after
/// `/api/`, an ID of `digits` digits and a token of `len` characters.
pub(crate) fn discord(label: &str, host: &str, version: &str, digits: usize, len: usize) -> String {
    format!(
        "https://{host}/api/{version}webhooks/{}/{}",
        number(&format!("{label} id"), digits),
        chars(&format!("{label} token"), URL64, len)
    )
}

/// A Slack incoming webhook URL made from `label`, with IDs of `ids` characters after their
/// letters and a secret of `len` characters.
pub(crate) fn slack_incoming(label: &str, ids: usize, len: usize) -> String {
    format!(
        "https://hooks.slack.com/services/T{}/B{}/{}",
        chars(&format!("{label} team"), CAPITALS, ids),
        chars(&format!("{label} hook"), CAPITALS, ids),
        chars(&format!("{label} secret"), ALNUM, len)
    )
}

/// The URL of a Slack workflow's webhook made from `label`, with a number of `digits` digits and a
/// secret of `len` characters.
pub(crate) fn slack_workflow(label: &str, digits: usize, len: usize) -> String {
    format!(
        "https://hooks.slack.com/workflows/T{}/A{}/{}/{}",
        chars(&format!("{label} team"), CAPITALS, 10),
        chars(&format!("{label} workflow"), CAPITALS, 10),
        number(&format!("{label} number"), digits),
        chars(&format!("{label} secret"), ALNUM, len)
    )
}

/// One URL of every form, scheme, host and version the detector reads, made from `label`, with its
/// kind.
pub(crate) fn every(label: &str) -> Vec<(Kind, String)> {
    let made = |tail: &str| format!("{label} {tail}");
    vec![
        (
            Kind::DiscordWebhook,
            discord(&made("discord"), "discord.com", "", 18, 68),
        ),
        (
            Kind::DiscordWebhook,
            discord(&made("discordapp"), "discordapp.com", "v10/", 19, 68),
        ),
        (
            Kind::DiscordWebhook,
            discord(&made("canary"), "canary.discord.com", "v9/", 17, 68),
        ),
        (
            Kind::DiscordWebhook,
            discord(&made("ptb"), "ptb.discordapp.com", "", 20, 72),
        ),
        (
            Kind::SlackIncomingWebhook,
            slack_incoming(&made("incoming"), 8, 24),
        ),
        (
            Kind::SlackIncomingWebhook,
            slack_incoming(&made("incoming long"), 10, 24),
        ),
        (
            Kind::SlackWorkflowWebhook,
            slack_workflow(&made("workflow"), 18, 24),
        ),
        (
            Kind::SlackIncomingWebhook,
            slack_incoming(&made("incoming http"), 9, 25).replacen("https", "http", 1),
        ),
    ]
}
