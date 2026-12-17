//! Tokens made at test time, in every form the detector reads. Their random parts come from
//! SHA-256 digests of a label, so no token made of them is anyone's, and the repository holds none.

use super::Kind;
use crate::testing::{base64, filler};

/// ASCII letters and digits.
pub(crate) const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The characters of base64url.
pub(crate) const URL64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// ASCII letters.
pub(crate) const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Lowercase hexadecimal digits.
pub(crate) const HEX: &[u8] = b"0123456789abcdef";

/// Base 32 as AWS writes it.
pub(crate) const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Decimal digits.
pub(crate) const DIGITS: &[u8] = b"0123456789";

/// Base 36 digits as GitLab writes them.
pub(crate) const BASE36: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// `len` characters of `alphabet` made from `label`.
pub(crate) fn chars(label: &str, alphabet: &[u8], len: usize) -> String {
    filler(label, len)
        .iter()
        .map(|&byte| char::from(alphabet[usize::from(byte) % alphabet.len()]))
        .collect()
}

/// A number of `len` digits made from `label`, whose first digit is not zero.
pub(crate) fn number(label: &str, len: usize) -> String {
    let first = chars(&format!("{label} first"), b"123456789", 1);
    first + &chars(label, DIGITS, len - 1)
}

/// `bytes` in base64url, without padding.
pub(crate) fn base64url(bytes: &[u8]) -> String {
    base64(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// `value` in base 36 as GitLab writes it: lowercase, with zeros in front up to `width` digits.
pub(crate) fn base36(mut value: u64, width: usize) -> String {
    let mut digits = Vec::new();
    while value > 0 {
        digits.push(BASE36[usize::try_from(value % 36).unwrap()]);
        value /= 36;
    }
    digits.resize(digits.len().max(width), b'0');
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

/// The CRC-32 of `bytes` that zlib computes, from a table of 256 entries, apart from the
/// detector's, which computes it one bit at a time.
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let table: Vec<u32> = (0..256_u32)
        .map(|entry| {
            (0..8).fold(entry, |crc, _| {
                if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                }
            })
        })
        .collect();
    !bytes.iter().fold(u32::MAX, |crc, &byte| {
        table[usize::try_from((crc ^ u32::from(byte)) & 0xFF).unwrap()] ^ (crc >> 8)
    })
}

/// A routable GitLab token made from `label`, as GitLab's code makes one: `prefix`, the base64url
/// of 16 random bytes, a routing payload and its length, `.`, the version `01` and `.` when
/// `versioned`, the length of the base64url in two base 36 digits, and the CRC-32 of everything
/// before it in seven.
pub(crate) fn routable(prefix: &str, label: &str, versioned: bool) -> String {
    let payload = format!("c:1\no:{}", chars(label, BASE36, 6));
    let mut encodable = filler(label, 16);
    encodable.extend_from_slice(payload.as_bytes());
    encodable.push(u8::try_from(payload.len()).unwrap());
    let encoded = base64url(&encodable);
    let length = base36(u64::try_from(encoded.len()).unwrap(), 2);
    let version = if versioned { ".01." } else { "." };
    let covered = format!("{prefix}{encoded}{version}{length}");
    let crc = base36(u64::from(crc32(covered.as_bytes())), 7);
    covered + &crc
}

/// A PyPI token made from `label` with `caveats`, as PyPI makes one: `pypi-` and the base64url of
/// a macaroon of version 2 that names pypi.org, with an identifier of 36 characters, the caveats
/// and a signature of 32 bytes.
pub(crate) fn pypi(label: &str, caveats: &[&str]) -> String {
    let mut macaroon = vec![2, 1, 8];
    macaroon.extend_from_slice(b"pypi.org");
    macaroon.extend_from_slice(&[2, 36]);
    let id = chars(&format!("{label} id"), HEX, 32);
    let id = format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    );
    macaroon.extend_from_slice(id.as_bytes());
    macaroon.push(0);
    for caveat in caveats {
        macaroon.extend_from_slice(&[2, u8::try_from(caveat.len()).unwrap()]);
        macaroon.extend_from_slice(caveat.as_bytes());
        macaroon.push(0);
    }
    macaroon.push(0);
    macaroon.extend_from_slice(&[6, 32]);
    macaroon.extend(filler(&format!("{label} signature"), 32));
    format!("pypi-{}", base64url(&macaroon))
}

/// A Discord token made from `label` with an ID of `digits` digits and a third part of `mac`
/// characters.
pub(crate) fn discord(label: &str, digits: usize, mac: usize) -> String {
    let id = base64(number(label, digits).as_bytes());
    format!(
        "{}.{}.{}",
        id.trim_end_matches('='),
        chars(&format!("{label} time"), URL64, 6),
        chars(&format!("{label} mac"), URL64, mac)
    )
}

/// A Telegram bot token made from `label` with an ID of `digits` digits.
pub(crate) fn telegram(label: &str, digits: usize) -> String {
    format!(
        "{}:A{}",
        number(label, digits),
        chars(&format!("{label} secret"), URL64, 34)
    )
}

/// The stateless form of a GitHub installation token made from `label`, with a JSON Web Token of
/// three parts of `lens` characters.
pub(crate) fn stateless(label: &str, lens: [usize; 3]) -> String {
    let parts: Vec<String> = lens
        .iter()
        .enumerate()
        .map(|(index, &len)| chars(&format!("{label} {index}"), URL64, len))
        .collect();
    format!("ghs_{}_{}", number(label, 7), parts.join("."))
}

/// One token of every form and prefix the detector reads, made from `label`, with its kind.
pub(crate) fn every(label: &str) -> Vec<(Kind, String)> {
    let made =
        |tail: &str, alphabet: &[u8], len: usize| chars(&format!("{label} {tail}"), alphabet, len);
    let mut tokens = vec![
        (
            Kind::GitHubPersonalAccessToken,
            format!("ghp_{}", made("ghp", ALNUM, 36)),
        ),
        (
            Kind::GitHubPersonalAccessToken,
            format!("ghp_{}", made("ghp long", ALNUM, 40)),
        ),
        (
            Kind::GitHubOAuthToken,
            format!("gho_{}", made("gho", ALNUM, 36)),
        ),
        (
            Kind::GitHubUserToken,
            format!("ghu_{}", made("ghu", ALNUM, 36)),
        ),
        (
            Kind::GitHubInstallationToken,
            format!("ghs_{}", made("ghs", ALNUM, 36)),
        ),
        (
            Kind::GitHubInstallationToken,
            stateless(&format!("{label} ghs"), [36, 80, 86]),
        ),
        (
            Kind::GitHubRefreshToken,
            format!("ghr_{}", made("ghr", ALNUM, 36)),
        ),
        (
            Kind::GitHubFineGrainedToken,
            format!(
                "github_pat_{}_{}",
                made("pat 1", ALNUM, 22),
                made("pat 2", ALNUM, 59)
            ),
        ),
        (
            Kind::NpmAccessToken,
            format!("npm_{}", made("npm", ALNUM, 36)),
        ),
        (Kind::PyPiApiToken, pypi(&format!("{label} pypi"), &[])),
        (
            Kind::PyPiApiToken,
            pypi(&format!("{label} pypi user"), &["[3,\"user\"]"]),
        ),
        (
            Kind::SlackBotToken,
            format!(
                "xoxb-{}-{}-{}",
                number(&format!("{label} team"), 12),
                number(&format!("{label} bot"), 13),
                made("bot", ALNUM, 24)
            ),
        ),
        (
            Kind::SlackBotToken,
            format!(
                "xoxb-{}-{}",
                number(&format!("{label} old"), 11),
                made("old", ALNUM, 24)
            ),
        ),
        (
            Kind::SlackUserToken,
            format!(
                "xoxp-{}-{}-{}-{}",
                number(&format!("{label} team"), 12),
                number(&format!("{label} user"), 12),
                number(&format!("{label} app"), 13),
                made("user", HEX, 32)
            ),
        ),
        (
            Kind::SlackAppToken,
            format!(
                "xapp-1-A{}-{}-{}",
                made("app id", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 10),
                number(&format!("{label} app"), 13),
                made("app", HEX, 64)
            ),
        ),
        (
            Kind::SlackConfigurationToken,
            format!("xoxe.xoxp-1-{}", made("xoxe p", ALNUM, 163)),
        ),
        (
            Kind::SlackConfigurationToken,
            format!("xoxe.xoxb-1-{}", made("xoxe b", ALNUM, 166)),
        ),
        (
            Kind::SlackConfigurationToken,
            format!("xoxe-1-{}", made("xoxe", ALNUM, 146)),
        ),
        (
            Kind::StripeLiveKey,
            format!("sk_live_{}", made("sk live", ALNUM, 24)),
        ),
        (
            Kind::StripeLiveKey,
            format!("rk_live_{}", made("rk live", ALNUM, 99)),
        ),
        (
            Kind::StripeTestKey,
            format!("sk_test_{}", made("sk test", ALNUM, 99)),
        ),
        (
            Kind::StripeTestKey,
            format!("rk_test_{}", made("rk test", ALNUM, 24)),
        ),
        (
            Kind::AwsAccessKeyId,
            format!("AKIA{}", made("akia", BASE32, 16)),
        ),
        (
            Kind::AwsTemporaryAccessKeyId,
            format!("ASIA{}", made("asia", BASE32, 16)),
        ),
        (
            Kind::GoogleApiKey,
            format!("AIza{}", made("aiza", URL64, 35)),
        ),
        (
            Kind::OpenAiApiKey,
            format!(
                "sk-proj-{}T3BlbkFJ{}",
                made("proj 1", URL64, 74),
                made("proj 2", URL64, 74)
            ),
        ),
        (
            Kind::OpenAiApiKey,
            format!(
                "sk-svcacct-{}T3BlbkFJ{}",
                made("svc 1", URL64, 58),
                made("svc 2", URL64, 58)
            ),
        ),
        (
            Kind::OpenAiApiKey,
            format!(
                "sk-{}T3BlbkFJ{}",
                made("legacy 1", ALNUM, 20),
                made("legacy 2", ALNUM, 20)
            ),
        ),
        (
            Kind::AnthropicApiKey,
            format!("sk-ant-api03-{}AA", made("api03", URL64, 93)),
        ),
        (
            Kind::AnthropicAdminKey,
            format!("sk-ant-admin01-{}AA", made("admin01", URL64, 93)),
        ),
        (
            Kind::HuggingFaceToken,
            format!("hf_{}", made("hf", LETTERS, 34)),
        ),
        (
            Kind::SendGridApiKey,
            format!("SG.{}.{}", made("sg 1", URL64, 22), made("sg 2", URL64, 43)),
        ),
        (
            Kind::DigitalOceanToken,
            format!("dop_v1_{}", made("dop", HEX, 64)),
        ),
        (
            Kind::DigitalOceanToken,
            format!("doo_v1_{}", made("doo", HEX, 64)),
        ),
        (
            Kind::DigitalOceanToken,
            format!("dor_v1_{}", made("dor", HEX, 64)),
        ),
        (
            Kind::DiscordToken,
            discord(&format!("{label} discord 17"), 17, 27),
        ),
        (
            Kind::DiscordToken,
            discord(&format!("{label} discord 18"), 18, 38),
        ),
        (
            Kind::DiscordToken,
            discord(&format!("{label} discord 19"), 19, 38),
        ),
        (
            Kind::TelegramBotToken,
            telegram(&format!("{label} telegram 8"), 8),
        ),
        (
            Kind::TelegramBotToken,
            telegram(&format!("{label} telegram 10"), 10),
        ),
    ];
    let gitlab = [
        ("glpat-", Kind::GitLabAccessToken, 20),
        ("gloas-", Kind::GitLabOAuthSecret, 64),
        ("gldt-", Kind::GitLabDeployToken, 20),
        ("glrt-", Kind::GitLabRunnerToken, 20),
        ("glrtr-", Kind::GitLabRunnerToken, 20),
        ("glcbt-", Kind::GitLabJobToken, 26),
        ("glptt-", Kind::GitLabTriggerToken, 40),
        ("glft-", Kind::GitLabFeedToken, 20),
        ("glimt-", Kind::GitLabIncomingMailToken, 25),
        ("glagent-", Kind::GitLabAgentToken, 50),
        ("glsoat-", Kind::GitLabScimToken, 20),
        ("glffct-", Kind::GitLabFeatureFlagToken, 20),
    ];
    for (prefix, kind, len) in gitlab {
        tokens.push((kind, format!("{prefix}{}", made(prefix, URL64, len))));
        tokens.push((kind, routable(prefix, &format!("{label} {prefix}"), true)));
    }
    tokens.push((
        Kind::GitLabAccessToken,
        routable("glpat-", &format!("{label} old"), false),
    ));
    tokens.push((
        Kind::GitLabRunnerToken,
        routable("glrt-t1_", &format!("{label} t1"), true),
    ));
    tokens
}
