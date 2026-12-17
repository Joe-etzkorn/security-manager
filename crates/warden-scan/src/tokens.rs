//! Provider tokens and API keys in the forms their providers give them (UT-DET-tokens,
//! `THREAT_MODEL.md` T13 and T27).
//!
//! Developers keep tokens in `.env` files, configuration, scripts, notebooks and shell history, and
//! paste them into notes and chats. Most providers start their tokens with a prefix of their own,
//! and [`find`] reports a token where a known prefix starts characters of the form the provider
//! gives its tokens: their alphabet, their length, their parts and, where the form has one, their
//! checksum. Discord and Telegram tokens have no prefix and are read by their parts. [`Kind`] gives
//! every form. A finding holds the kind and the place of a token, never a character of it.
//!
//! # Reading
//!
//! - **Edges.** A token stands apart: the characters on either side of it are not ASCII letters or
//!   digits, `_` or `-`. It may follow an escape that stands for a line break or a tab (`\n`, `\r`,
//!   `\t`), as in a string that holds several lines, and a Telegram token may follow `/bot`, as in
//!   the addresses of Telegram's Bot API.
//! - **Forms.** A form is the one its provider documents, or the one gitleaks and TruffleHog, two
//!   open-source secret scanners, read where they agree. Forms whose tokens have grown longer over
//!   the years (GitHub's and Stripe's) take any length from the shortest.
//! - **Checksum.** GitLab's routable tokens end with the CRC-32 of the characters before it, in
//!   base 36, as GitLab's code computes it, and one is reported only when it matches: a routable
//!   token cut short or changed is not. No other checksum is checked.
//! - **Placeholders.** The random part of a token must take at least 6 distinct characters, fewer
//!   than half of its neighbouring characters may follow one another in ASCII order, and it must
//!   hold a digit or letters of both cases, which keeps out `xxxx…`, `0000…`, `abcdef…` and
//!   `your_token_here`. The random part of an AWS key ID has capitals and no lowercase letters, and
//!   is spared the last test. A random part fails these tests by chance less than once in a
//!   million. AWS documents its examples with key IDs that end in `EXAMPLE`, and those are not
//!   reported.
//!
//! # Limits
//!
//! Not found (`THREAT_MODEL.md` §15.1, G27): tokens without a prefix of their own other than
//! Discord's and Telegram's, such as AWS secret access keys, Azure keys and the API keys of most
//! exchanges; prefixes an administrator chooses, as GitLab allows on its own servers; providers and
//! forms that [`Kind`] does not list, Slack's retired `xoxa-`, `xoxr-` and `xoxs-` tokens among
//! them, whose forms the sources do not agree on; tokens broken over lines or into groups, or that
//! touch an ASCII letter or digit, `_` or `-`, the end of an escape such as `\uXXXX` or `%3D`
//! included. Test keys that a provider documents are reported like any token, and so are expired
//! ones (`THREAT_MODEL.md` §15.2).
//!
//! # Memory
//!
//! The text belongs to the caller, and the detector reads its characters in place. It decodes only
//! the first part of a Discord token, which holds the account's ID, and wipes it; the CRC-32 it
//! computes over a GitLab token is the one the token itself ends with.

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use crate::base64::Bytes;
use crate::location::{Location, Positions};
use crate::units::plain;

/// Fewest distinct characters the random part of a token takes.
const DISTINCT: usize = 6;

/// Fewest characters of the JSON Web Token in the stateless form of a GitHub installation token:
/// as many as the classic form has after its prefix.
const JWT_SHORTEST: usize = 36;

/// Fewest characters of base64url after the prefix of a GitLab token of the classic form.
const GITLAB_SHORTEST: usize = 20;

/// Fewest characters of base64url before the first `.` of a routable GitLab token, as GitLab's own
/// tests read them.
const ROUTABLE_SHORTEST: usize = 27;

/// Base 36 digits of the version of a routable GitLab token.
const ROUTABLE_VERSION: usize = 2;

/// Base 36 digits that end a routable GitLab token: two for the length of its base64url, then
/// [`CRC_DIGITS`] for its checksum.
const ROUTABLE_END: usize = 9;

/// Base 36 digits of the CRC-32 that ends a routable GitLab token.
const CRC_DIGITS: usize = 7;

/// Fewest characters of the last group of a Slack token, its random part.
const SLACK_RANDOM: usize = 18;

/// Characters of an AWS key ID after its prefix.
const AWS: usize = 16;

/// The suffix of the example key IDs of AWS's documentation.
const AWS_EXAMPLE: &[u8] = b"EXAMPLE";

/// `OpenAI` in base64, which OpenAI's keys hold.
const OPENAI_MARKER: &[u8] = b"T3BlbkFJ";

/// Fewest characters on either side of [`OPENAI_MARKER`] in an OpenAI key.
const OPENAI_SIDE: usize = 20;

/// Characters of an Anthropic key after its prefix, ending with [`ANTHROPIC_END`].
const ANTHROPIC: usize = 95;

/// The end of an Anthropic key.
const ANTHROPIC_END: &[u8] = b"AA";

/// Characters of the two parts of a SendGrid key after its prefix.
const SENDGRID: [usize; 2] = [22, 43];

/// Characters of the second part of a Discord token.
const DISCORD_TIME: usize = 6;

/// Fewest characters of the third part of a Discord token.
const DISCORD_MAC: usize = 27;

/// Fewest and most digits of a Telegram bot's ID.
const TELEGRAM_ID: [usize; 2] = [8, 10];

/// Characters of a Telegram bot token after its `:`.
const TELEGRAM_SECRET: usize = 35;

/// A token found in a text. It holds the token's kind and place, never a character of the token,
/// so it can be logged and reported as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Token {
    /// What the token is.
    pub kind: Kind,
    /// From the token's first character to its last, its prefix included.
    pub location: Location,
}

/// The kinds of token the detector finds, each with its form. Base64url characters are ASCII
/// letters and digits, `_` and `-`.
///
/// GitLab's tokens share a form: their prefix, then either 20 or more characters of base64url, or,
/// in GitLab's routable form, 27 or more of them, `.`, a version in two base 36 digits (lowercase)
/// and `.`, which GitLab added in April 2025, and nine base 36 digits, the last seven of which are
/// the CRC-32 of all the characters before them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A GitHub personal access token (classic), long-lived: `ghp_` and 36 or more ASCII letters
    /// and digits.
    GitHubPersonalAccessToken,
    /// A GitHub fine-grained personal access token, which lives up to a year, or without end:
    /// `github_pat_` and 82 or more ASCII letters, digits and `_`.
    GitHubFineGrainedToken,
    /// A GitHub OAuth app access token, long-lived: `gho_` and 36 or more ASCII letters and digits.
    GitHubOAuthToken,
    /// A GitHub App user access token, which expires after 8 hours: `ghu_` and 36 or more ASCII
    /// letters and digits.
    GitHubUserToken,
    /// A GitHub App installation access token, which expires after an hour: `ghs_` and 36 or more
    /// ASCII letters and digits, or, in the stateless form GitHub has issued since April 2026 and
    /// documents as `ghs_APPID_JWT`, `ghs_`, the app's ID in digits, `_` and a JSON Web Token:
    /// three parts of base64url joined by `.`, 36 or more characters in all.
    GitHubInstallationToken,
    /// A GitHub App refresh token, which lives 6 months and gets new user access tokens: `ghr_` and
    /// 36 or more ASCII letters and digits.
    GitHubRefreshToken,
    /// A GitLab personal, project, group or impersonation access token: `glpat-` and GitLab's form.
    GitLabAccessToken,
    /// A GitLab OAuth application secret: `gloas-` and GitLab's form.
    GitLabOAuthSecret,
    /// A GitLab deploy token: `gldt-` and GitLab's form.
    GitLabDeployToken,
    /// A GitLab runner authentication token: `glrt-` or `glrtr-` and GitLab's form.
    GitLabRunnerToken,
    /// A GitLab CI/CD job token, valid while its job runs: `glcbt-` and GitLab's form.
    GitLabJobToken,
    /// A GitLab pipeline trigger token: `glptt-` and GitLab's form.
    GitLabTriggerToken,
    /// A GitLab feed token: `glft-` and GitLab's form.
    GitLabFeedToken,
    /// A GitLab incoming mail token: `glimt-` and GitLab's form.
    GitLabIncomingMailToken,
    /// A token of the GitLab agent for Kubernetes: `glagent-` and GitLab's form.
    GitLabAgentToken,
    /// A GitLab SCIM token: `glsoat-` and GitLab's form.
    GitLabScimToken,
    /// A GitLab feature flags client token: `glffct-` and GitLab's form.
    GitLabFeatureFlagToken,
    /// An npm access token: `npm_` and 36 ASCII letters and digits.
    NpmAccessToken,
    /// A PyPI API token: `pypi-` and 114 or more characters of base64url that start with
    /// `AgEIcHlwaS5vcmc`, the start of a macaroon that names pypi.org. The shortest macaroon PyPI
    /// makes, with its 36-character identifier and no caveat, takes 114.
    PyPiApiToken,
    /// A Slack bot token: `xoxb-` and two or more groups of ASCII letters and digits joined by `-`,
    /// the first all digits and the last 18 or more characters long.
    SlackBotToken,
    /// A Slack user token: `xoxp-` and the groups of a bot token.
    SlackUserToken,
    /// A Slack app-level token: `xapp-` and the groups of a bot token.
    SlackAppToken,
    /// A Slack configuration token, `xoxe.xoxb-` or `xoxe.xoxp-`, or its refresh token, `xoxe-`,
    /// and the groups of a bot token.
    SlackConfigurationToken,
    /// A Stripe secret or restricted key of live mode: `sk_live_` or `rk_live_` and 20 or more
    /// ASCII letters and digits.
    StripeLiveKey,
    /// A Stripe secret or restricted key of test mode, which reaches test data only: `sk_test_` or
    /// `rk_test_` and 20 or more ASCII letters and digits.
    StripeTestKey,
    /// The ID of an AWS access key of an IAM user or the root user, whose secret access key is
    /// usually written next to it: `AKIA` and 16 characters of base 32 (`A` to `Z`, `2` to `7`).
    AwsAccessKeyId,
    /// The ID of a temporary AWS access key, from AWS STS: `ASIA` and 16 characters of base 32.
    AwsTemporaryAccessKeyId,
    /// A Google API key: `AIza` and 35 characters of base64url.
    GoogleApiKey,
    /// An OpenAI API key: `sk-` and characters of base64url that hold `T3BlbkFJ`, `OpenAI` in
    /// base64, with 20 or more of them on either side.
    OpenAiApiKey,
    /// An Anthropic API key: `sk-ant-api03-` and 95 characters of base64url that end with `AA`.
    AnthropicApiKey,
    /// An Anthropic Admin API key: `sk-ant-admin01-` and 95 characters of base64url that end with
    /// `AA`.
    AnthropicAdminKey,
    /// A Hugging Face access token: `hf_` and 34 ASCII letters and digits.
    HuggingFaceToken,
    /// A SendGrid API key: `SG.`, 22 characters of base64url, `.` and 43 more.
    SendGridApiKey,
    /// A DigitalOcean personal access, OAuth or refresh token: `dop_v1_`, `doo_v1_` or `dor_v1_`
    /// and 64 lowercase hexadecimal digits.
    DigitalOceanToken,
    /// A Discord bot or user token: three parts of base64url joined by `.`. The first is the
    /// account's ID, 17 to 19 digits, in base64 (23, 24 or 26 characters); the second has 6
    /// characters and the third 27 or more.
    DiscordToken,
    /// A Telegram bot token: the bot's ID, 8 to 10 digits, `:` and 35 characters of base64url, the
    /// first `A`.
    TelegramBotToken,
}

/// A prefix, the kind of token it starts, and the form of the characters after it.
struct Rule {
    /// The prefix.
    prefix: &'static [u8],
    /// The kind of the tokens it starts.
    kind: Kind,
    /// The form of their characters after it.
    form: Form,
}

/// The form of a token's characters after its prefix.
#[derive(Clone, Copy)]
enum Form {
    /// From the fewest to the most characters of a class, all of them random.
    Run(Class, usize, usize),
    /// AWS key IDs: [`AWS`] characters of base 32, which do not end as AWS's examples do. Base 32
    /// has no lowercase letters, so a key ID is checked with [`patterned`] alone.
    Aws,
    /// GitHub's installation tokens: the classic form or the stateless one.
    Installation,
    /// GitLab's tokens: the classic form or the routable one.
    GitLab,
    /// Slack's groups.
    Slack,
    /// OpenAI's keys: base64url around [`OPENAI_MARKER`].
    OpenAi,
    /// Anthropic's keys: [`ANTHROPIC`] characters of base64url, the last [`ANTHROPIC_END`].
    Anthropic,
    /// SendGrid's keys: two parts of base64url.
    SendGrid,
}

/// The characters a part of a token is made of.
#[derive(Clone, Copy)]
enum Class {
    /// ASCII letters and digits.
    Alnum,
    /// ASCII letters, digits and `_`.
    AlnumUnderscore,
    /// Base64url: ASCII letters, digits, `_` and `-`.
    Url64,
    /// Lowercase hexadecimal digits.
    Hex,
}

/// The longest length a form takes, for the forms with no limit.
const ANY: usize = usize::MAX;

/// The rules, each prefix before any shorter one it starts with.
const RULES: [Rule; 41] = [
    rule(
        b"ghp_",
        Kind::GitHubPersonalAccessToken,
        Form::Run(Class::Alnum, 36, ANY),
    ),
    rule(
        b"gho_",
        Kind::GitHubOAuthToken,
        Form::Run(Class::Alnum, 36, ANY),
    ),
    rule(
        b"ghu_",
        Kind::GitHubUserToken,
        Form::Run(Class::Alnum, 36, ANY),
    ),
    rule(b"ghs_", Kind::GitHubInstallationToken, Form::Installation),
    rule(
        b"ghr_",
        Kind::GitHubRefreshToken,
        Form::Run(Class::Alnum, 36, ANY),
    ),
    rule(
        b"github_pat_",
        Kind::GitHubFineGrainedToken,
        Form::Run(Class::AlnumUnderscore, 82, ANY),
    ),
    rule(b"glpat-", Kind::GitLabAccessToken, Form::GitLab),
    rule(b"gloas-", Kind::GitLabOAuthSecret, Form::GitLab),
    rule(b"gldt-", Kind::GitLabDeployToken, Form::GitLab),
    rule(b"glrt-", Kind::GitLabRunnerToken, Form::GitLab),
    rule(b"glrtr-", Kind::GitLabRunnerToken, Form::GitLab),
    rule(b"glcbt-", Kind::GitLabJobToken, Form::GitLab),
    rule(b"glptt-", Kind::GitLabTriggerToken, Form::GitLab),
    rule(b"glft-", Kind::GitLabFeedToken, Form::GitLab),
    rule(b"glimt-", Kind::GitLabIncomingMailToken, Form::GitLab),
    rule(b"glagent-", Kind::GitLabAgentToken, Form::GitLab),
    rule(b"glsoat-", Kind::GitLabScimToken, Form::GitLab),
    rule(b"glffct-", Kind::GitLabFeatureFlagToken, Form::GitLab),
    rule(
        b"npm_",
        Kind::NpmAccessToken,
        Form::Run(Class::Alnum, 36, 36),
    ),
    rule(
        b"pypi-AgEIcHlwaS5vcmc",
        Kind::PyPiApiToken,
        // 114 characters of base64url in all, 15 of them in the prefix.
        Form::Run(Class::Url64, 99, ANY),
    ),
    rule(b"xoxb-", Kind::SlackBotToken, Form::Slack),
    rule(b"xoxp-", Kind::SlackUserToken, Form::Slack),
    rule(b"xapp-", Kind::SlackAppToken, Form::Slack),
    rule(b"xoxe.xoxb-", Kind::SlackConfigurationToken, Form::Slack),
    rule(b"xoxe.xoxp-", Kind::SlackConfigurationToken, Form::Slack),
    rule(b"xoxe-", Kind::SlackConfigurationToken, Form::Slack),
    rule(
        b"sk_live_",
        Kind::StripeLiveKey,
        Form::Run(Class::Alnum, 20, ANY),
    ),
    rule(
        b"rk_live_",
        Kind::StripeLiveKey,
        Form::Run(Class::Alnum, 20, ANY),
    ),
    rule(
        b"sk_test_",
        Kind::StripeTestKey,
        Form::Run(Class::Alnum, 20, ANY),
    ),
    rule(
        b"rk_test_",
        Kind::StripeTestKey,
        Form::Run(Class::Alnum, 20, ANY),
    ),
    rule(b"AKIA", Kind::AwsAccessKeyId, Form::Aws),
    rule(b"ASIA", Kind::AwsTemporaryAccessKeyId, Form::Aws),
    rule(b"AIza", Kind::GoogleApiKey, Form::Run(Class::Url64, 35, 35)),
    rule(b"sk-ant-api03-", Kind::AnthropicApiKey, Form::Anthropic),
    rule(b"sk-ant-admin01-", Kind::AnthropicAdminKey, Form::Anthropic),
    rule(b"sk-", Kind::OpenAiApiKey, Form::OpenAi),
    rule(
        b"hf_",
        Kind::HuggingFaceToken,
        Form::Run(Class::Alnum, 34, 34),
    ),
    rule(b"SG.", Kind::SendGridApiKey, Form::SendGrid),
    rule(
        b"dop_v1_",
        Kind::DigitalOceanToken,
        Form::Run(Class::Hex, 64, 64),
    ),
    rule(
        b"doo_v1_",
        Kind::DigitalOceanToken,
        Form::Run(Class::Hex, 64, 64),
    ),
    rule(
        b"dor_v1_",
        Kind::DigitalOceanToken,
        Form::Run(Class::Hex, 64, 64),
    ),
];

/// A rule, written short.
const fn rule(prefix: &'static [u8], kind: Kind, form: Form) -> Rule {
    Rule { prefix, kind, form }
}

/// Every token in `text`, in text order. The tokens do not overlap.
#[must_use]
pub fn find(text: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut positions = Positions::new(text);
    let mut at = 0;
    while at < text.len() {
        if let Some((kind, end)) = token(text, at) {
            tokens.push(Token {
                kind,
                location: Location {
                    start: at,
                    end,
                    first: positions.of(at),
                    // A token is ASCII and not empty, so its last byte is its last character.
                    last: positions.of(end - 1),
                },
            });
            at = end;
        } else {
            at += 1;
        }
    }
    tokens
}

/// The kind and end of the token that starts at byte `at` of `text`, if one does. Every token
/// starts with an ASCII character, so `at` is a character boundary when one does.
fn token(text: &str, at: usize) -> Option<(Kind, usize)> {
    let bytes = text.as_bytes();
    if starts(bytes, at) {
        let rest = bytes.get(at..)?;
        let found = RULES.iter().find_map(|rule| {
            let from = at + rule.prefix.len();
            rest.starts_with(rule.prefix)
                .then(|| rule.form.end(bytes, at, from))
                .flatten()
                .map(|end| (rule.kind, end))
        });
        if found.is_some() {
            return found;
        }
        if let Some(end) = discord(text, at) {
            return Some((Kind::DiscordToken, end));
        }
    }
    let bot = bytes
        .get(..at)
        .is_some_and(|before| before.ends_with(b"/bot"));
    if starts(bytes, at) || bot {
        return telegram(bytes, at).map(|end| (Kind::TelegramBotToken, end));
    }
    None
}

impl Form {
    /// The end of the token whose prefix runs from byte `start` to byte `from` of `bytes`, if the
    /// characters from `from` have this form and stand apart from those after them.
    fn end(self, bytes: &[u8], start: usize, from: usize) -> Option<usize> {
        match self {
            Self::Run(class, fewest, most) => {
                let end = from + run(bytes, from, |byte| class.has(byte));
                let part = bytes.get(from..end)?;
                ((fewest..=most).contains(&part.len()) && ends(bytes, end) && !placeholder(part))
                    .then_some(end)
            }
            Self::Aws => {
                let end = from + run(bytes, from, is_base32);
                let part = bytes.get(from..end)?;
                let example = part.ends_with(AWS_EXAMPLE);
                (part.len() == AWS && ends(bytes, end) && !example && !patterned(part))
                    .then_some(end)
            }
            Self::Installation => Self::Run(Class::Alnum, 36, ANY)
                .end(bytes, start, from)
                .or_else(|| stateless(bytes, from)),
            Self::GitLab => gitlab(bytes, start, from),
            Self::Slack => slack(bytes, from),
            Self::OpenAi => openai(bytes, from),
            Self::Anthropic => {
                let end = from + run(bytes, from, is_word);
                let part = bytes.get(from..end)?;
                let ending = part.ends_with(ANTHROPIC_END);
                (part.len() == ANTHROPIC && ending && !placeholder(part)).then_some(end)
            }
            Self::SendGrid => sendgrid(bytes, from),
        }
    }
}

impl Class {
    /// Whether `byte` is one of the class's characters.
    const fn has(self, byte: u8) -> bool {
        match self {
            Self::Alnum => byte.is_ascii_alphanumeric(),
            Self::AlnumUnderscore => byte.is_ascii_alphanumeric() || byte == b'_',
            Self::Url64 => is_word(byte),
            Self::Hex => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        }
    }
}

/// The end of the stateless form of a GitHub installation token, from byte `from`, just after
/// `ghs_`: the app's ID in digits, `_`, and a JSON Web Token of three parts of base64url joined by
/// `.`, [`JWT_SHORTEST`] or more characters in all.
fn stateless(bytes: &[u8], from: usize) -> Option<usize> {
    let digits = run(bytes, from, |byte| byte.is_ascii_digit());
    if digits == 0 || bytes.get(from + digits) != Some(&b'_') {
        return None;
    }
    let jwt = from + digits + 1;
    let mut end = jwt;
    for part in 0..3 {
        if part > 0 {
            if bytes.get(end) != Some(&b'.') {
                return None;
            }
            end += 1;
        }
        let len = run(bytes, end, is_word);
        if len == 0 {
            return None;
        }
        end += len;
    }
    let token = bytes.get(jwt..end)?;
    (token.len() >= JWT_SHORTEST && !placeholder(token)).then_some(end)
}

/// The end of a GitLab token whose prefix runs from byte `start` to byte `from`. A token of the
/// routable form must end with its checksum; a token of the classic form is its characters of
/// base64url.
fn gitlab(bytes: &[u8], start: usize, from: usize) -> Option<usize> {
    let end = from + run(bytes, from, is_word);
    let part = bytes.get(from..end)?;
    if let Some(routable) = routable_end(bytes, end) {
        return (part.len() >= ROUTABLE_SHORTEST && checksum_matches(bytes.get(start..routable)?))
            .then_some(routable);
    }
    (part.len() >= GITLAB_SHORTEST && !placeholder(part)).then_some(end)
}

/// The end of the part of a routable GitLab token that follows its base64url, which ends at byte
/// `at`: `.`, the version and `.` if the token has them, and [`ROUTABLE_END`] base 36 digits.
fn routable_end(bytes: &[u8], at: usize) -> Option<usize> {
    if bytes.get(at) != Some(&b'.') {
        return None;
    }
    let mut from = at + 1;
    let version = run(bytes, from, is_base36);
    if version == ROUTABLE_VERSION && bytes.get(from + version) == Some(&b'.') {
        from += version + 1;
    }
    let digits = run(bytes, from, is_base36);
    let end = from + digits;
    (digits == ROUTABLE_END && ends(bytes, end)).then_some(end)
}

/// Whether the last [`CRC_DIGITS`] characters of `token`, a routable GitLab token, are the CRC-32
/// of the characters before them in base 36, as GitLab writes it: lowercase, zeros in front.
fn checksum_matches(token: &[u8]) -> bool {
    let Some(split) = token.len().checked_sub(CRC_DIGITS) else {
        return false;
    };
    let (covered, written) = token.split_at(split);
    base36(written) == Some(u64::from(crc32(covered)))
}

/// The CRC-32 of `bytes` that zlib computes (ISO-HDLC: reflected polynomial `0xEDB88320`, all bits
/// set at the start and inverted at the end), one bit at a time.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let low = crc & 1;
            crc >>= 1;
            if low == 1 {
                crc ^= 0xEDB8_8320;
            }
        }
    }
    !crc
}

/// The value of `digits`, base 36 digits in lowercase, or `None` when it overflows.
fn base36(digits: &[u8]) -> Option<u64> {
    digits.iter().try_fold(0_u64, |value, &digit| {
        let digit = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'z' => digit - b'a' + 10,
            _ => return None,
        };
        value.checked_mul(36)?.checked_add(u64::from(digit))
    })
}

/// The end of a Slack token whose groups start at byte `from`: two or more groups of ASCII letters
/// and digits joined by `-`, the first all digits and the last, the random part, at least
/// [`SLACK_RANDOM`] characters long.
fn slack(bytes: &[u8], from: usize) -> Option<usize> {
    let mut end = from;
    let mut groups = 0_usize;
    let mut last = from..from;
    loop {
        let len = run(bytes, end, |byte| byte.is_ascii_alphanumeric());
        let group = bytes.get(end..end + len)?;
        let digits = group.iter().all(u8::is_ascii_digit);
        if len == 0 || (groups == 0 && !digits) {
            return None;
        }
        groups += 1;
        last = end..end + len;
        end += len;
        if bytes.get(end) != Some(&b'-') {
            break;
        }
        end += 1;
    }
    let random = bytes.get(last)?;
    let long = random.len() >= SLACK_RANDOM;
    (groups >= 2 && long && ends(bytes, end) && !placeholder(random)).then_some(end)
}

/// The end of an OpenAI key whose characters start at byte `from`, just after `sk-`: base64url
/// that holds [`OPENAI_MARKER`] with [`OPENAI_SIDE`] or more characters on either side, neither of
/// them a placeholder.
fn openai(bytes: &[u8], from: usize) -> Option<usize> {
    let end = from + run(bytes, from, is_word);
    let part = bytes.get(from..end)?;
    let marker = part
        .windows(OPENAI_MARKER.len())
        .enumerate()
        .filter(|&(_, window)| window == OPENAI_MARKER)
        .map(|(at, _)| at)
        .find(|&at| at >= OPENAI_SIDE && part.len() - at - OPENAI_MARKER.len() >= OPENAI_SIDE)?;
    let before = part.get(..marker)?;
    let after = part.get(marker + OPENAI_MARKER.len()..)?;
    (!placeholder(before) && !placeholder(after)).then_some(end)
}

/// The end of a SendGrid key whose parts start at byte `from`, just after `SG.`: the two parts of
/// [`SENDGRID`], joined by `.`, neither of them a placeholder.
fn sendgrid(bytes: &[u8], from: usize) -> Option<usize> {
    let [first_len, second_len] = SENDGRID;
    let first_end = from + run(bytes, from, is_word);
    let first = bytes.get(from..first_end)?;
    if first.len() != first_len || bytes.get(first_end) != Some(&b'.') {
        return None;
    }
    let second_start = first_end + 1;
    let end = second_start + run(bytes, second_start, is_word);
    let second = bytes.get(second_start..end)?;
    (second.len() == second_len && !placeholder(first) && !placeholder(second)).then_some(end)
}

/// The end of a Discord token that starts at byte `at` of `text`, its three parts as [`Kind`]
/// gives them. The token does not follow a `.`, which would make it part of a longer chain of
/// parts.
fn discord(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if at.checked_sub(1).and_then(|before| bytes.get(before)) == Some(&b'.') {
        return None;
    }
    let id_len = run(bytes, at, |byte| byte.is_ascii_alphanumeric());
    let digits = match id_len {
        23 => 17,
        24 => 18,
        26 => 19,
        _ => return None,
    };
    // The ID's digits encode to letters and digits only, and the first is not zero.
    let mut id = Bytes::new(plain(text, at), digits);
    for index in 0..digits {
        let digit = id.byte(index)?;
        if !digit.is_ascii_digit() || (index == 0 && digit == b'0') {
            return None;
        }
    }
    let time = at + id_len + 1;
    let mac = time + DISCORD_TIME + 1;
    let joined = bytes.get(time - 1) == Some(&b'.') && bytes.get(mac - 1) == Some(&b'.');
    if !joined || run(bytes, time, is_word) != DISCORD_TIME {
        return None;
    }
    let end = mac + run(bytes, mac, is_word);
    let part = bytes.get(mac..end)?;
    (part.len() >= DISCORD_MAC && !placeholder(part)).then_some(end)
}

/// The end of a Telegram bot token that starts at byte `at`: the bot's ID, `:` and the secret, as
/// [`Kind`] gives them. The ID does not start with zero.
fn telegram(bytes: &[u8], at: usize) -> Option<usize> {
    let [fewest, most] = TELEGRAM_ID;
    let digits = run(bytes, at, |byte| byte.is_ascii_digit());
    let id = (fewest..=most).contains(&digits) && bytes.get(at) != Some(&b'0');
    if !id || bytes.get(at + digits) != Some(&b':') {
        return None;
    }
    let from = at + digits + 1;
    let end = from + run(bytes, from, is_word);
    let secret = bytes.get(from..end)?;
    let first = secret.first() == Some(&b'A');
    (secret.len() == TELEGRAM_SECRET && first && !placeholder(secret)).then_some(end)
}

/// Whether a token may start at byte `at` of `bytes`: at the start of the text, after a character
/// that is not part of a word ([`is_word`]), or after an escape that stands for a line break or a
/// tab.
pub(crate) fn starts(bytes: &[u8], at: usize) -> bool {
    let Some(before) = at.checked_sub(1) else {
        return true;
    };
    match bytes.get(before) {
        Some(&byte) if is_word(byte) => {
            let escape = before
                .checked_sub(1)
                .and_then(|slash| bytes.get(slash))
                .is_some_and(|&slash| slash == b'\\');
            escape && matches!(byte, b'n' | b'r' | b't')
        }
        _ => true,
    }
}

/// Whether a token that ends at byte `end` of `bytes` stands apart from what follows it: the text
/// ends there, or a character that is not part of a word follows.
pub(crate) fn ends(bytes: &[u8], end: usize) -> bool {
    !bytes.get(end).copied().is_some_and(is_word)
}

/// Whether `byte` is part of a word around a token: an ASCII letter or digit, `_` or `-`. These
/// are also the characters of base64url.
pub(crate) const fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// Whether `byte` is a digit of base 32 as AWS writes it: `A` to `Z` and `2` to `7`.
const fn is_base32(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'2'..=b'7')
}

/// Whether `byte` is a base 36 digit as GitLab writes it: `0` to `9` and `a` to `z`.
const fn is_base36(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'z')
}

/// How many bytes of `bytes` from `at` on are in `class`.
pub(crate) fn run(bytes: &[u8], at: usize, class: impl Fn(u8) -> bool) -> usize {
    bytes.get(at..).map_or(0, |rest| {
        rest.iter().take_while(|&&byte| class(byte)).count()
    })
}

/// Whether `part`, the random part of a token, is a placeholder: its characters repeat or count up
/// ([`patterned`]), or it is written in words ([`worded`]).
pub(crate) fn placeholder(part: &[u8]) -> bool {
    patterned(part) || worded(part)
}

/// Whether `part` takes fewer than [`DISTINCT`] distinct characters, as `xxxx…`, `XXXX…` and
/// `0000…` do, or half its neighbouring characters or more follow one another in ASCII order, as in
/// `abcdef…` and `123456…`.
fn patterned(part: &[u8]) -> bool {
    let mut seen = [false; 128];
    for &byte in part {
        if let Some(slot) = seen.get_mut(usize::from(byte)) {
            *slot = true;
        }
    }
    let distinct = seen.iter().filter(|&&seen| seen).count();
    let ascending = part
        .windows(2)
        .filter(|pair| matches!(pair, [first, second] if first.wrapping_add(1) == *second))
        .count();
    distinct < DISTINCT || ascending * 2 >= part.len().saturating_sub(1)
}

/// Whether `part` holds no digit and its letters all have one case, as the words written in place
/// of a token do (`your_token_here`, `YOURSECRETKEY`). A random part of 18 characters or more, from
/// an alphabet of both cases and digits, does so less than once in a million.
fn worded(part: &[u8]) -> bool {
    let lower = part.iter().any(u8::is_ascii_lowercase);
    let upper = part.iter().any(u8::is_ascii_uppercase);
    !part.iter().any(u8::is_ascii_digit) && !(lower && upper)
}
