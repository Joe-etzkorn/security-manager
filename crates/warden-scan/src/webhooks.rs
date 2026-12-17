//! Webhook URLs, which let whoever holds one post to a channel (UT-DET-webhook, `THREAT_MODEL.md`
//! T13 and T27).
//!
//! Discord and Slack give each webhook a URL that carries its secret: whoever holds the URL posts
//! to the channel as the webhook, with no other credential, and stealers send what they take to
//! Discord webhooks (T24). People keep these URLs in bot code, scripts, CI configuration and `.env`
//! files. [`find`] reports a webhook URL where a scheme and its provider's address start characters
//! of the form the provider gives its webhooks, and [`Kind`] gives every form. A finding holds the
//! kind and the place of the URL, from its scheme to the last character of its secret, never a
//! character of it.
//!
//! # Reading
//!
//! - **Edges.** A URL starts with `https://`, or with `http://`, which holds the same secret; the
//!   scheme does not follow an ASCII letter or digit, `_` or `-`, unless that is the end of an
//!   escape that stands for a line break or a tab (`\n`, `\r`, `\t`). The secret is not followed
//!   by one; what follows it, such as Discord's `/slack` or `?wait=true`, is not part of the
//!   finding.
//! - **Forms.** Each form is the one its provider documents, as far as the code that reads its URLs
//!   agrees: for Discord, the parsers of the libraries discord.py and discord.js, and for Slack,
//!   gitleaks and TruffleHog, two open-source secret scanners. A Discord ID has 17 to 20 digits,
//!   as discord.py reads it, and a token at least the 68 characters discord.js reads, with no
//!   maximum, as in discord.py. A Slack ID has at least the 8 capitals and digits after its letter
//!   of Slack's own example, and a secret and a workflow's number have the lengths TruffleHog
//!   reads. These lengths keep out the shortened URLs of examples.
//! - **Placeholders.** A secret must pass the placeholder tests of the token detector
//!   ([`crate::tokens`]): at least 6 distinct characters, fewer than half of its neighbouring
//!   characters counting up, and a digit or letters of both cases, which keeps out the
//!   `XXXXXXXXXXXXXXXXXXXXXXXX` of Slack's documentation.
//!
//! # Limits
//!
//! Not found (`THREAT_MODEL.md` §15.1, G28): webhooks of other services, Microsoft Teams' and
//! Google Chat's among them (the token detector finds the Google API key that a Google Chat
//! webhook URL holds); the webhooks of Slack's workflow triggers (`hooks.slack.com/triggers/`),
//! whose form Slack shows only in an example and gitleaks alone reads; Slack IDs shorter than the 8
//! characters after the letter of Slack's own example; URLs written another way: without a scheme,
//! with capitals in the scheme or the address, with their slashes escaped (`\/`, as some JSON
//! encoders write them) or percent-encoded, or broken over lines; URLs whose scheme touches an
//! ASCII letter or digit, `_` or `-`, the end of an escape such as `\uXXXX` included; and a real
//! secret that fails the placeholder tests, less than once in a million.
//!
//! # Memory
//!
//! The text belongs to the caller, and the detector reads its characters in place; it decodes
//! nothing.

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use crate::location::{Location, Positions};
use crate::tokens::{ends, is_word, placeholder, run, starts};

/// The schemes a webhook URL starts with. Discord and Slack serve their webhooks over HTTPS, but a
/// URL written with `http://` holds the same secret, and discord.js and gitleaks read it.
const SCHEMES: [&[u8]; 2] = [b"https://", b"http://"];

/// The names that may stand before Discord's domains: those of its test clients.
const DISCORD_CLIENTS: [&[u8]; 2] = [b"canary.", b"ptb."];

/// Discord's domains with the start of its API's path: `discordapp.com` is its former domain.
const DISCORD_HOSTS: [&[u8]; 2] = [b"discord.com/api/", b"discordapp.com/api/"];

/// The path of a Discord webhook after the API's version, if the URL names one.
const DISCORD_WEBHOOKS: &[u8] = b"webhooks/";

/// Fewest and most digits of a Discord webhook's ID, a snowflake.
const DISCORD_ID: [usize; 2] = [17, 20];

/// Fewest characters of a Discord webhook's token.
const DISCORD_TOKEN: usize = 68;

/// The address and path of Slack's incoming webhooks.
const SLACK_SERVICES: &[u8] = b"hooks.slack.com/services/";

/// The address and path of the webhooks of Slack's Workflow Builder.
const SLACK_WORKFLOWS: &[u8] = b"hooks.slack.com/workflows/";

/// Fewest capitals and digits of a Slack ID after its letter.
const SLACK_ID: usize = 8;

/// Fewest and most digits of the number in the URL of a Slack workflow's webhook.
const SLACK_NUMBER: [usize; 2] = [17, 19];

/// Fewest and most characters of the secret of a Slack webhook.
const SLACK_SECRET: [usize; 2] = [23, 25];

/// A webhook URL found in a text. It holds the URL's kind and place, never a character of it, so
/// it can be logged and reported as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Webhook {
    /// What the URL is.
    pub kind: Kind,
    /// From the first character of the scheme to the last character of the URL's secret.
    pub location: Location,
}

/// The kinds of webhook URL the detector finds, each with its form, which may also start with
/// `http://`. Base64url characters are ASCII letters and digits, `_` and `-`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A Discord webhook: `https://discord.com/api/webhooks/`, the webhook's ID, 17 to 20 digits
    /// of which the first is not zero, `/` and its token, 68 or more characters of base64url. The
    /// domain may also be `discordapp.com`, Discord's former domain, and either may follow
    /// `canary.` or `ptb.`, the subdomains of Discord's test builds; the path may name a version of
    /// the API, as in `/api/v10/webhooks/`.
    DiscordWebhook,
    /// A Slack incoming webhook: `https://hooks.slack.com/services/`, the workspace's ID (`T` and 8
    /// or more capitals and digits), `/`, the webhook's ID (`B` and 8 or more capitals and
    /// digits), `/` and its secret, 23 to 25 ASCII letters and digits.
    SlackIncomingWebhook,
    /// A webhook of Slack's Workflow Builder: `https://hooks.slack.com/workflows/`, the workspace's
    /// ID, `/`, the workflow's ID (`A` and 8 or more capitals and digits), `/`, a number of 17 to
    /// 19 digits, `/` and the secret, 23 to 25 ASCII letters and digits.
    SlackWorkflowWebhook,
}

/// Every webhook URL in `text`, in text order. The URLs do not overlap.
#[must_use]
pub fn find(text: &str) -> Vec<Webhook> {
    let bytes = text.as_bytes();
    let mut webhooks = Vec::new();
    let mut positions = Positions::new(text);
    let mut done = 0;
    for (start, _) in text.match_indices("http") {
        if start < done || !starts(bytes, start) {
            continue;
        }
        let rest = bytes.get(start..).unwrap_or_default();
        let Some(scheme) = SCHEMES.into_iter().find(|scheme| rest.starts_with(scheme)) else {
            continue;
        };
        if let Some((kind, end)) = webhook(bytes, start + scheme.len()) {
            webhooks.push(Webhook {
                kind,
                location: Location {
                    start,
                    end,
                    first: positions.of(start),
                    // A webhook URL is ASCII and not empty, so its last byte is its last character.
                    last: positions.of(end - 1),
                },
            });
            done = end;
        }
    }
    webhooks
}

/// The kind and end of the webhook URL whose address starts at byte `from` of `bytes`, just after
/// its scheme, if one does.
fn webhook(bytes: &[u8], from: usize) -> Option<(Kind, usize)> {
    let rest = bytes.get(from..)?;
    if rest.starts_with(SLACK_SERVICES) {
        let at = slack_id(bytes, from + SLACK_SERVICES.len(), b'T')?;
        let at = slack_id(bytes, at, b'B')?;
        return slack_secret(bytes, at).map(|end| (Kind::SlackIncomingWebhook, end));
    }
    if rest.starts_with(SLACK_WORKFLOWS) {
        let at = slack_id(bytes, from + SLACK_WORKFLOWS.len(), b'T')?;
        let at = slack_id(bytes, at, b'A')?;
        let [fewest, most] = SLACK_NUMBER;
        let digits = run(bytes, at, |byte| byte.is_ascii_digit());
        if !(fewest..=most).contains(&digits) || bytes.get(at + digits) != Some(&b'/') {
            return None;
        }
        return slack_secret(bytes, at + digits + 1).map(|end| (Kind::SlackWorkflowWebhook, end));
    }
    discord(bytes, from).map(|end| (Kind::DiscordWebhook, end))
}

/// The end of a Discord webhook URL whose address starts at byte `from`, its parts as [`Kind`]
/// gives them.
fn discord(bytes: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    if let Some(client) = DISCORD_CLIENTS
        .into_iter()
        .find(|client| bytes.get(at..).is_some_and(|rest| rest.starts_with(client)))
    {
        at += client.len();
    }
    let host = DISCORD_HOSTS
        .into_iter()
        .find(|host| bytes.get(at..).is_some_and(|rest| rest.starts_with(host)))?;
    at += host.len();
    // A version of the API, as in `v10/`.
    if bytes.get(at) == Some(&b'v') {
        let digits = run(bytes, at + 1, |byte| byte.is_ascii_digit());
        if digits > 0 && bytes.get(at + 1 + digits) == Some(&b'/') {
            at += digits + 2;
        }
    }
    if !bytes.get(at..)?.starts_with(DISCORD_WEBHOOKS) {
        return None;
    }
    at += DISCORD_WEBHOOKS.len();
    let [fewest, most] = DISCORD_ID;
    let digits = run(bytes, at, |byte| byte.is_ascii_digit());
    let id = (fewest..=most).contains(&digits) && bytes.get(at) != Some(&b'0');
    if !id || bytes.get(at + digits) != Some(&b'/') {
        return None;
    }
    let token = at + digits + 1;
    // The token's characters are those of a word, so the run ends where the token stands apart.
    let end = token + run(bytes, token, is_word);
    let part = bytes.get(token..end)?;
    (part.len() >= DISCORD_TOKEN && !placeholder(part)).then_some(end)
}

/// The end of a Slack ID that starts at byte `at`, and of the `/` after it: `letter` and
/// [`SLACK_ID`] or more capitals and digits.
fn slack_id(bytes: &[u8], at: usize, letter: u8) -> Option<usize> {
    if bytes.get(at) != Some(&letter) {
        return None;
    }
    let len = run(bytes, at + 1, |byte| {
        byte.is_ascii_uppercase() || byte.is_ascii_digit()
    });
    (len >= SLACK_ID && bytes.get(at + 1 + len) == Some(&b'/')).then_some(at + len + 2)
}

/// The end of the secret of a Slack webhook that starts at byte `at`: [`SLACK_SECRET`] ASCII
/// letters and digits that stand apart and are no placeholder.
fn slack_secret(bytes: &[u8], at: usize) -> Option<usize> {
    let [fewest, most] = SLACK_SECRET;
    let end = at + run(bytes, at, |byte| byte.is_ascii_alphanumeric());
    let secret = bytes.get(at..end)?;
    ((fewest..=most).contains(&secret.len()) && ends(bytes, end) && !placeholder(secret))
        .then_some(end)
}
