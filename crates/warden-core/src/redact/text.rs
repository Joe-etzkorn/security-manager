//! D14 redaction of free text (`THREAT_MODEL.md` §4.5): command lines, URLs, registry values,
//! file names and journal targets pass through [`TextRedactor`] before Warden stores, logs or
//! shows them.
//!
//! The rules, applied in this order:
//!
//! 1. **Profile paths.** A path inside a user profile starts with [`PROFILE_MARKER`] instead
//!    of the profile directory, so user names do not end up in the event store. Known
//!    profile directories are matched exactly (they may contain spaces); for any other name
//!    the profiles root plus one path segment is replaced. The shared folders `Public`,
//!    `Default`, `Default User` and `All Users` stay.
//! 2. **URLs.** Everything from `://` to the end of the URL is treated as a URL, whatever
//!    precedes it: user information becomes `****@`, the query string and the fragment become
//!    `?****` or `#****`, and each path segment goes through rules 3 and 4. The scheme is shown
//!    unless it is token-shaped, and a URL nested in the path of another
//!    (`https://web.archive.org/web/2020/https://...`) has its user information masked too.
//! 3. **Secret-bearing names.** The value after a name such as `password`, `token`, `secret`,
//!    `authorization`, `cookie` or `mnemonic`, or a name ending in `password`, `secret`,
//!    `token` or `key`, is replaced by [`MASK`] whatever its shape. The scheme word of an
//!    `Authorization` value stays (`Bearer ****`) and the rest of the line is masked, as is a
//!    cookie list, and `-u`, `--user` or `--proxy-user` followed by `user:password` keeps the
//!    user.
//! 4. **Token-shaped runs** are cut to their first 4 and last 2 characters (see
//!    [`is_token_shaped`]).
//! 5. **Unsafe characters.** Control characters other than tab and newline, and Unicode
//!    bidirectional formatting characters, are written as `<U+XXXX>`; CRLF becomes LF. Stored
//!    text therefore cannot inject terminal sequences or reorder a line, and a right-to-left
//!    override in a file name (T03) stays visible as such.
//!
//! The rules are heuristics and err on the side of hiding too much: a long mixed-case
//! identifier with digits may be shortened. What they cannot recognise is listed in
//! `THREAT_MODEL.md` §4.5.

use core::fmt::Write as _;

use super::{MASK, is_unsafe_to_echo, redact};

/// What the directory of a user profile becomes.
pub const PROFILE_MARKER: &str = "%USERPROFILE%";

/// Shortest run judged by its character mix alone.
const MIN_TOKEN_LEN: usize = 20;

/// Shortest single-case run (hex keys, hashes, base32 tokens) that counts as a token.
const MIN_SINGLE_CASE_TOKEN_LEN: usize = 32;

/// Characters a run with a known credential prefix needs after the prefix.
const MIN_PREFIXED_TAIL_LEN: usize = 8;

/// Prefixes of credential formats that providers document. A run that starts with one and is
/// long enough is a token whatever its character mix (`AKIA` keys are upper case and digits
/// only, for example).
const TOKEN_PREFIXES: &[&str] = &[
    "AIza",
    "AKIA",
    "ASIA",
    "eyJ",
    "ghp_",
    "gho_",
    "ghr_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "glpat-",
    "hf_",
    "npm_",
    "pypi-",
    "rk_live_",
    "rk_test_",
    "sk-",
    "sk_live_",
    "sk_test_",
    "whsec_",
    "xapp-",
    "xoxa-",
    "xoxb-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
];

/// Microsoft publisher IDs that end package names (`..._8wekyb3d8bbwe`). They are public and
/// appear in many paths, so they do not make a run look like a token.
const PUBLISHER_SUFFIXES: &[&str] = &["_8wekyb3d8bbwe", "_cw5n1h2txyewy"];

/// Folders under the profiles root that belong to no user, longest first.
const SHARED_PROFILE_NAMES: &[&str] = &["default user", "all users", "default", "public"];

/// Names whose value is a secret only when they are the whole name, compared in lower case:
/// `rp`, the run-as password of `schtasks`. As an ending it would match ordinary words (`corp`,
/// `sharp`) and the relying party of identity protocols (`webauthn-rp`).
const SECRET_NAMES: &[&str] = &["rp"];

/// Names, and endings of names, whose value is a secret, compared in lower case: `key` and
/// `AccountKey`, `token` and `GITHUB_TOKEN`, `pass` and `DB_PASS` or the `-storepass` of Java's
/// `keytool`, `pw` and PuTTY's `-pw`, `pin` and `ADMIN_PIN`, `auth` and npm's `_auth`,
/// `Proxy-Authorization`, `seed_phrase`, `PHPSESSID`, and `sessionid`, the session cookie of
/// Django. The short endings also match ordinary words (`bypass`, `spin`, `noauth`). A name
/// counts only where a value follows it, after `=` or `:`, or after a blank when the name is a
/// switch or a configuration-style name (see [`push_named_value`]), so those words rarely mask
/// anything, and masking a value that is not secret is the safer mistake.
const SECRET_NAME_SUFFIXES: &[&str] = &[
    "auth",
    "authorization",
    "bearer",
    "cookie",
    "credential",
    "credentials",
    "key",
    "mnemonic",
    "pass",
    "passwd",
    "password",
    "phrase",
    "pin",
    "pw",
    "pwd",
    "secret",
    "seed",
    "sessid",
    "sessionid",
    "sig",
    "signature",
    "token",
];

/// Switches whose value may be `user:password` (`curl -u`, `--proxy-user`). The part after the
/// first colon is masked; a value without a colon names a user only.
const USER_PAIR_SWITCHES: &[&str] = &["proxy-user", "u", "user"];

/// Authentication schemes that precede the credential in an `Authorization` value, or in the
/// value of another secret-bearing name (`X-Auth: Basic ...`).
const AUTH_SCHEMES: &[&str] = &["basic", "bearer", "digest", "negotiate", "ntlm", "token"];

/// Redacts free text by the D14 rules.
///
/// Build one from the machine's profile layout (the `ProfilesDirectory` value and the
/// profile directories listed under the `ProfileList` key) and share it: [`Self::redact`]
/// takes `&self`. The [`Default`] redactor knows no profiles and applies rules 2 to 5 only.
#[derive(Clone, Debug, Default)]
pub struct TextRedactor {
    /// Profile directories of local accounts, longest first.
    profiles: Vec<String>,
    /// Directories that hold profiles, such as `C:\Users`.
    roots: Vec<String>,
}

impl TextRedactor {
    /// A redactor for a machine whose profiles live under `roots` (normally `C:\Users`) and
    /// whose accounts have the profile directories `profiles`. Trailing separators are
    /// ignored and empty entries dropped. Other spellings of a root, such as the NT device
    /// path `\Device\HarddiskVolume3\Users` that kernel file events carry, are passed as
    /// further roots.
    #[must_use]
    pub fn new<P, R>(profiles: P, roots: R) -> Self
    where
        P: IntoIterator,
        P::Item: AsRef<str>,
        R: IntoIterator,
        R::Item: AsRef<str>,
    {
        let clean = |path: &str| path.trim_end_matches(['\\', '/']).to_owned();
        let mut profiles: Vec<String> = profiles
            .into_iter()
            .map(|path| clean(path.as_ref()))
            .filter(|path| !path.is_empty())
            .collect();
        // Longest first, so `C:\Users\alice.old` is tried before `C:\Users\alice`.
        profiles.sort_by_key(|path| core::cmp::Reverse(path.len()));
        profiles.dedup();
        let roots = roots
            .into_iter()
            .map(|path| clean(path.as_ref()))
            .filter(|path| !path.is_empty())
            .collect();
        Self { profiles, roots }
    }

    /// Applies the D14 rules to `text`.
    ///
    /// ```
    /// use warden_core::redact::text::TextRedactor;
    ///
    /// let redactor = TextRedactor::new([r"C:\Users\alice"], [r"C:\Users"]);
    /// assert_eq!(
    ///     redactor.redact(r"C:\Users\alice\Downloads\setup.exe --password hunter2"),
    ///     r"%USERPROFILE%\Downloads\setup.exe --password ****"
    /// );
    /// assert_eq!(
    ///     redactor.redact("curl https://example.com/files?sig=abc#part"),
    ///     "curl https://example.com/files?****"
    /// );
    /// ```
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let text = text.replace("\r\n", "\n");
        let text = self.replace_profiles(&text);
        let mut out = String::with_capacity(text.len());
        redact_span(&text, &mut out, Context::Text);
        out
    }

    /// Rule 1: replaces profile directories with [`PROFILE_MARKER`].
    fn replace_profiles(&self, text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut index = 0;
        while let Some(&byte) = bytes.get(index) {
            // A path starts after a byte that is not a letter or digit. Inside a run of
            // separators only the first position is tried: a profile or root that starts with
            // one (`\Device\...`) would otherwise rescan the whole run from every position, which
            // a crafted command line of 32,767 backslashes turns into quadratic work.
            let starts_path = index
                .checked_sub(1)
                .and_then(|previous| bytes.get(previous))
                .is_none_or(|previous| {
                    !previous.is_ascii_alphanumeric()
                        && !(is_separator(*previous) && is_separator(byte))
                });
            if starts_path && let Some(end) = self.profile_at(bytes, index) {
                out.push_str(text.get(copied..index).unwrap_or_default());
                out.push_str(PROFILE_MARKER);
                copied = end;
                index = end;
                continue;
            }
            index += 1;
        }
        out.push_str(text.get(copied..).unwrap_or_default());
        out
    }

    /// The end of the profile directory that starts at `start`, if one does.
    fn profile_at(&self, bytes: &[u8], start: usize) -> Option<usize> {
        for profile in &self.profiles {
            if let Some(end) = match_path(bytes, start, profile)
                && ends_segment(bytes, end)
            {
                return Some(end);
            }
        }
        for root in &self.roots {
            let Some(after_root) = match_path(bytes, start, root) else {
                continue;
            };
            let name_start = skip_separators(bytes, after_root);
            if name_start == after_root {
                continue;
            }
            let rest = bytes.get(name_start..).unwrap_or_default();
            let shared = SHARED_PROFILE_NAMES.iter().any(|name| {
                rest.get(..name.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(name.as_bytes()))
                    && ends_segment(bytes, name_start + name.len())
            });
            let name_len = rest
                .iter()
                .take_while(|byte| !is_segment_end(**byte))
                .count();
            if !shared && name_len > 0 {
                return Some(name_start + name_len);
            }
        }
        None
    }
}

/// Matches `path` at `start`: letters compare without regard to ASCII case, a separator in
/// `path` matches one or more `\` or `/` (so doubled backslashes and forward slashes match),
/// and a drive colon also matches `$` (administrative shares such as `\\host\C$\Users`).
fn match_path(bytes: &[u8], start: usize, path: &str) -> Option<usize> {
    let mut index = start;
    for (position, expected) in path.bytes().enumerate() {
        if is_separator(expected) {
            let after = skip_separators(bytes, index);
            if after == index {
                return None;
            }
            index = after;
            continue;
        }
        let actual = *bytes.get(index)?;
        let matched = actual.eq_ignore_ascii_case(&expected)
            || (position == 1 && expected == b':' && actual == b'$');
        if !matched {
            return None;
        }
        index += 1;
    }
    Some(index)
}

const fn is_separator(byte: u8) -> bool {
    matches!(byte, b'\\' | b'/')
}

fn skip_separators(bytes: &[u8], start: usize) -> usize {
    start
        + bytes
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|byte| is_separator(**byte))
            .count()
}

/// Bytes that end a path segment: separators, characters Windows forbids in names, quotes,
/// list separators, whitespace and controls.
const fn is_segment_end(byte: u8) -> bool {
    matches!(
        byte,
        b'\\' | b'/' | b'"' | b'\'' | b'<' | b'>' | b':' | b'|' | b'?' | b'*' | b';' | b','
    ) || byte.is_ascii_whitespace()
        || byte.is_ascii_control()
}

fn ends_segment(bytes: &[u8], index: usize) -> bool {
    bytes.get(index).is_none_or(|byte| is_segment_end(*byte))
}

/// Where a span of text sits, which decides what separates runs and how far a URL goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    /// Free text: `/` belongs to runs because base64 uses it.
    Text,
    /// The path of a URL: `/` separates segments, which are judged one by one, and a nested
    /// URL ends with the path.
    UrlPath,
}

/// Bytes that make up a run: the base64 and base64url alphabets plus `~` and `%`, and `*`, so
/// that a cut token (`ghp_****Xy`) stays one run when a redacted text is redacted again.
const fn is_run_byte(byte: u8, context: Context) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'+' | b'=' | b'_' | b'-' | b'~' | b'%' | b'*')
        || (byte == b'/' && matches!(context, Context::Text))
}

/// Rules 2 to 5 over `text`, appending the result to `out`.
///
/// The text is read from left to right, and where two readings overlap the one that starts
/// first wins: a secret-bearing name masks a URL in its value, and a URL's query string masks
/// the names in it. Every unit this produces redacts to itself, which keeps a redacted text
/// unchanged when it is redacted again: a cut token keeps its first and last characters, so
/// the characters on either side of it still separate the same units.
fn redact_span(text: &str, out: &mut String, context: Context) {
    let bytes = text.as_bytes();
    let mut index = 0;
    while let Some(rest) = text.get(index..) {
        let Some(&first) = bytes.get(index) else {
            break;
        };
        if rest.starts_with("://") {
            index += match context {
                Context::Text => push_url(rest, out),
                Context::UrlPath => push_nested_url(rest, out),
            };
            continue;
        }
        if is_run_byte(first, context) {
            index += push_run(rest, context, out);
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        push_char(ch, out);
        index += ch.len_utf8();
    }
}

/// Bytes of a URL scheme. RFC 3986 also allows `.`, which this leaves out: `.` ends a run, so
/// a scheme with a dot would start in the middle of a word, and the part of the URL from `://`
/// on is masked the same way without it.
const fn is_scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-')
}

/// Appends `ch`, written as `<U+XXXX>` when it is unsafe to echo (rule 5).
fn push_char(ch: char, out: &mut String) {
    if is_unsafe_to_echo(ch) && ch != '\n' && ch != '\t' {
        // Writing to a `String` cannot fail.
        let _ = write!(out, "<U+{:04X}>", u32::from(ch));
    } else {
        out.push(ch);
    }
}

fn push_escaped(text: &str, out: &mut String) {
    for ch in text.chars() {
        push_char(ch, out);
    }
}

/// The end of the URL whose `://` starts `text`: the first whitespace, `"`, `<`, `>`, backtick
/// or character that is unsafe to echo.
///
/// Characters that are not valid in a URL but appear in typed or escaped ones (`'`, `|`, `^`,
/// `{`, `}`) do not end it: ending the URL there would keep the rest of a query string.
fn url_end(text: &str) -> usize {
    text.char_indices()
        .find(|(_, ch)| {
            ch.is_whitespace() || matches!(ch, '"' | '<' | '>' | '`') || is_unsafe_to_echo(*ch)
        })
        .map_or(text.len(), |(index, _)| index)
}

/// Rule 2 for the URL whose `://` starts `text`; its scheme, if it has one, has already been
/// written. The host and the path shape stay. Returns the bytes consumed.
fn push_url(text: &str, out: &mut String) -> usize {
    let end = url_end(text);
    let rest = text.get(3..end).unwrap_or_default();
    out.push_str("://");
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at_checked(authority_end).unwrap_or((rest, ""));
    push_authority(authority, out);
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let (path, tail) = rest.split_at_checked(path_end).unwrap_or((rest, ""));
    redact_span(path, out, Context::UrlPath);
    if let Some(first) = tail.chars().next() {
        out.push(first);
        out.push_str(MASK);
    }
    end
}

/// Rule 2 for a URL nested in the path of another, whose `://` starts `text`: the enclosing
/// URL has already split off its query string and fragment, so only the authority, up to the
/// next `/`, is left to handle, and the caller goes on with the rest of the path. Handling it
/// in place rather than through [`push_url`] keeps the work linear and the recursion one level
/// deep, however many URLs a crafted path nests (`://://://...`). Returns the bytes consumed.
fn push_nested_url(text: &str, out: &mut String) -> usize {
    let rest = text.get(3..).unwrap_or_default();
    let authority_end = rest.find('/').unwrap_or(rest.len());
    out.push_str("://");
    push_authority(rest.get(..authority_end).unwrap_or_default(), out);
    3 + authority_end
}

/// The authority of a URL: user information becomes `****@` and the host stays.
fn push_authority(authority: &str, out: &mut String) {
    match authority.rsplit_once('@') {
        Some((_, host)) => {
            out.push_str(MASK);
            out.push('@');
            push_escaped(host, out);
        }
        None => push_escaped(authority, out),
    }
}

/// Whether `name` carries a secret value. The log layer applies the same test to field names
/// (`crate::log`).
pub(crate) fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_NAMES.contains(&lower.as_str())
        || SECRET_NAME_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

fn count_blanks(bytes: &[u8], start: usize) -> usize {
    bytes
        .get(start..)
        .unwrap_or_default()
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count()
}

/// What a secret-bearing name says about the value after it.
#[derive(Clone, Copy)]
enum ValueKind {
    /// The value is a secret: a word or a quoted string, or a scheme word and the credential
    /// after it (`Basic dXNl...`), all masked.
    Secret,
    /// An `Authorization` value: the scheme word stays and the credential after it is masked.
    Authorization,
    /// A cookie list: every cookie up to the end of the line is masked.
    Cookies,
    /// `user:password` or a user name alone: the user goes through rules 4 and 5, and the part
    /// after the colon is masked.
    UserPair,
}

impl ValueKind {
    /// The kind of value that follows `lower`, a name in lower case, if it is secret-bearing.
    fn of(lower: &str, is_switch: bool) -> Option<Self> {
        if lower.ends_with("authorization") {
            Some(Self::Authorization)
        } else if lower.ends_with("cookie") {
            Some(Self::Cookies)
        } else if is_secret_name(lower) {
            Some(Self::Secret)
        } else if is_switch && USER_PAIR_SWITCHES.contains(&lower) {
            Some(Self::UserPair)
        } else {
            None
        }
    }
}

/// A value at the start of a text: a quoted string or a bare word.
struct ValueSpan<'a> {
    /// The opening quote, when the value is quoted.
    quote: Option<char>,
    /// The value without its quotes.
    inner: &'a str,
    /// Whether the closing quote is present.
    closed: bool,
}

impl<'a> ValueSpan<'a> {
    /// Reads the value at the start of `text`.
    ///
    /// A quoted value ends at its closing quote or, when that is missing, at the end of the
    /// line. A bare word ends at a space, a tab, a line feed, `"` or one of the shell
    /// operators `;`, `&` and `|`: only characters that an unquoted value cannot contain end
    /// it, because stopping at `)`, `,` or `'` would reveal the rest of a password that
    /// contains one. Control and bidirectional characters stay inside the word, where they
    /// are masked or escaped (rule 5); ending the word there would make the escape, which
    /// starts with `<`, parse differently when a redacted text is redacted again.
    fn parse(text: &'a str) -> Self {
        let bytes = text.as_bytes();
        if let Some(&quote) = bytes.first()
            && matches!(quote, b'"' | b'\'')
        {
            let rest = text.get(1..).unwrap_or_default();
            let inner_len = rest
                .bytes()
                .take_while(|byte| *byte != quote && *byte != b'\n')
                .count();
            return Self {
                quote: Some(char::from(quote)),
                inner: rest.get(..inner_len).unwrap_or_default(),
                closed: rest.as_bytes().get(inner_len) == Some(&quote),
            };
        }
        let len = bytes
            .iter()
            .take_while(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'"' | b';' | b'&' | b'|'))
            .count();
        Self {
            quote: None,
            inner: text.get(..len).unwrap_or_default(),
            closed: false,
        }
    }

    /// The bytes the value takes in the text, quotes included.
    fn len(&self) -> usize {
        let quotes = usize::from(self.quote.is_some()) + usize::from(self.closed);
        // Both quote characters are ASCII, so each takes one byte.
        quotes + self.inner.len()
    }

    /// Appends the value with its quotes, writing the inner part with `inner`.
    fn push_with(&self, out: &mut String, inner: impl FnOnce(&mut String)) {
        if let Some(quote) = self.quote {
            out.push(quote);
        }
        inner(out);
        if self.closed
            && let Some(quote) = self.quote
        {
            out.push(quote);
        }
    }

    /// Appends the value with its inner part replaced by [`MASK`].
    fn push_masked(&self, out: &mut String) {
        self.push_with(out, |out| {
            if !self.inner.is_empty() {
                out.push_str(MASK);
            }
        });
    }
}

/// Rule 3 at the start of `text`: `name=value`, `name: value`, `"name": "value"`,
/// `--name value`, `-name value`, `/name:value` or `CONFIG_NAME value` with a secret-bearing
/// name, and `-u user:password` with a user switch. Appends the name and the masked value and
/// returns the bytes consumed, or `None` when the rule does not apply.
fn push_named_value(text: &str, out: &mut String) -> Option<usize> {
    let bytes = text.as_bytes();
    let switch_len = if text.starts_with("--") {
        2
    } else {
        usize::from(text.starts_with(['-', '/']))
    };
    let name_len = bytes
        .get(switch_len..)?
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        .count();
    let name_end = switch_len + name_len;
    let name = text.get(switch_len..name_end)?;
    // A token-shaped run is not a name even when it ends in `key` or `token`: it is cut by
    // rule 4 instead of being copied into the output as the name of a masked value.
    if name.is_empty() || is_token_shaped(name) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let kind = ValueKind::of(&lower, switch_len > 0)?;
    // The closing quote of a JSON or YAML key.
    let after_name = name_end + usize::from(matches!(bytes.get(name_end), Some(b'"' | b'\'')));
    let blanks = count_blanks(bytes, after_name);
    let separator = after_name + blanks;
    let value_start = match bytes.get(separator) {
        // `-u://host/?query` is a URL glued to the switch, not a user name: rule 2 masks its
        // query string. After any other name, `://` starts a value that is masked whole.
        Some(b':')
            if matches!(kind, ValueKind::UserPair)
                && text
                    .get(separator..)
                    .is_some_and(|rest| rest.starts_with("://")) =>
        {
            return None;
        }
        Some(b'=' | b':') => separator + 1 + count_blanks(bytes, separator + 1),
        // A blank separates the value only after a switch (`--password value`), after the
        // word `Bearer`, and after a configuration-style name with an underscore
        // (`GITHUB_TOKEN value`); after an ordinary word it is just prose.
        Some(&next)
            if blanks > 0 && (switch_len > 0 || lower == "bearer" || lower.contains('_')) =>
        {
            // A word that starts with `-` is the next switch. Command-line parsers do not
            // take it as a value either, so a secret that starts with `-` has to be written
            // `--name=-...`, which the separator case above covers.
            if next == b'-' {
                return None;
            }
            after_name + blanks
        }
        _ => return None,
    };
    let (head, rest) = text.split_at_checked(value_start)?;
    let value = ValueSpan::parse(rest);
    let consumed = match kind {
        // A credential written after its scheme (`X-Auth: Basic dXNl...`) is masked as in an
        // `Authorization` value, quoted or not. The scheme word is masked as well: after a name
        // other than `Authorization` it could be the secret itself.
        ValueKind::Secret => {
            out.push_str(head);
            value.push_masked(out);
            match scheme_prefix_len(rest) {
                Some(prefix_len) => {
                    // The scheme word is unquoted, so `value` is that word and the blanks
                    // after it end the prefix.
                    out.push_str(rest.get(value.len()..prefix_len).unwrap_or_default());
                    let credential = rest.get(prefix_len..).unwrap_or_default();
                    prefix_len + push_masked_line(credential, out)
                }
                None => value.len(),
            }
        }
        ValueKind::Authorization => {
            out.push_str(head);
            push_authorization(rest, out)
        }
        ValueKind::Cookies => {
            out.push_str(head);
            push_masked_line(rest, out)
        }
        ValueKind::UserPair => {
            // A value without a colon names a user (`/user:alice`) and is handled like the
            // user part of a pair. Handing it back to the ordinary rules instead would let
            // them mask characters that end it (a quote or `|` in a query string), and a
            // second redaction would then read a longer value with a colon in it.
            let (user, password) = value
                .inner
                .split_once(':')
                .map_or((value.inner, None), |(user, password)| {
                    (user, Some(password))
                });
            out.push_str(head);
            value.push_with(out, |out| {
                push_plain(user, out);
                if let Some(password) = password {
                    out.push(':');
                    if !password.is_empty() {
                        out.push_str(MASK);
                    }
                }
            });
            value.len()
        }
    };
    Some(value_start + consumed)
}

/// Masks an `Authorization` value and returns the bytes consumed. A known scheme word followed
/// by a blank stays, so `Bearer ****` still says what kind of credential was there; everything
/// after it on the line is masked, which covers schemes whose credentials are several words
/// (`Digest username="...", response="..."`).
fn push_authorization(text: &str, out: &mut String) -> usize {
    let Some(prefix_len) = scheme_prefix_len(text) else {
        return push_masked_line(text, out);
    };
    out.push_str(text.get(..prefix_len).unwrap_or_default());
    let credential = text.get(prefix_len..).unwrap_or_default();
    prefix_len + push_masked_line(credential, out)
}

/// The length of an unquoted known scheme word and the blanks after it at the start of `text`
/// (`Bearer ` in `Bearer abc`), or `None` when `text` does not start with one.
fn scheme_prefix_len(text: &str) -> Option<usize> {
    let word = ValueSpan::parse(text);
    let scheme_len = word.inner.len();
    let blanks = count_blanks(text.as_bytes(), scheme_len);
    (word.quote.is_none()
        && blanks > 0
        && AUTH_SCHEMES
            .iter()
            .any(|scheme| word.inner.eq_ignore_ascii_case(scheme)))
    .then_some(scheme_len + blanks)
}

/// Masks a header-style value at the start of `text` (a cookie list or a credential) and
/// returns the bytes consumed: a quoted value up to its closing quote, anything else up to the
/// end of the line.
fn push_masked_line(text: &str, out: &mut String) -> usize {
    let value = ValueSpan::parse(text);
    if value.quote.is_some() {
        value.push_masked(out);
        return value.len();
    }
    let len = line_value_len(text);
    if len > 0 {
        out.push_str(MASK);
    }
    len
}

/// The length of an unquoted header-style value at the start of `text` (`a=1; b="x y"`): up to
/// the end of the line or a double quote that does not open a quoted parameter, so every
/// cookie of a list and every parameter of a credential is hidden.
fn line_value_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'\n' => break,
            b'"' if index
                .checked_sub(1)
                .and_then(|previous| bytes.get(previous))
                == Some(&b'=') =>
            {
                // A quoted parameter ends at its closing quote or the end of the line.
                let inner = bytes.get(index + 1..).unwrap_or_default();
                let inner_len = inner
                    .iter()
                    .take_while(|byte| !matches!(byte, b'"' | b'\n'))
                    .count();
                index += 1 + inner_len + usize::from(inner.get(inner_len) == Some(&b'"'));
            }
            b'"' => break,
            _ => index += 1,
        }
    }
    index
}

/// Rules 4 and 5 alone over `text`: each run is judged on its own and every other character
/// escaped. The user part of a pair goes through these only; rule 3 would let a crafted value
/// nest pairs as deep as the text is long.
fn push_plain(text: &str, out: &mut String) {
    let mut index = 0;
    while let Some(rest) = text.get(index..) {
        let run = rest
            .bytes()
            .take_while(|byte| is_run_byte(*byte, Context::Text))
            .count();
        if run > 0 {
            push_judged(rest.get(..run).unwrap_or_default(), out);
            index += run;
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        push_char(ch, out);
        index += ch.len_utf8();
    }
}

/// Appends `text`, cut to its first and last characters when it is token-shaped (rule 4) and
/// escaped otherwise (rule 5).
fn push_judged(text: &str, out: &mut String) {
    if is_token_shaped(text) {
        out.push_str(&redact(text));
    } else {
        push_escaped(text, out);
    }
}

/// Rules 2 to 4 for the run at the start of `text`. Returns the bytes consumed, more than the
/// run when a secret-bearing name masks a value that goes on past it.
///
/// - A secret-bearing name at the start of the run, or right after an `=` in it, masks its
///   value (rule 3): `--build-arg=NPM_TOKEN=...` keeps `--build-arg=NPM_TOKEN=`.
/// - Otherwise each part between two `=` is judged on its own by rule 4, so `--key-id=<token>`
///   keeps `--key-id=` and cuts the token. Splitting at every `=` keeps a cut part free of `=`,
///   so a second redaction finds the same parts.
/// - When `://` follows the run, the scheme starts at the first letter of the scheme
///   characters that end it, so `--url=https://`, `_https://` and curl's `-xhttp://` all start
///   a URL. The scheme is judged by rule 4 like a part, and the URL is handled by
///   [`push_url`].
fn push_run(text: &str, context: Context, out: &mut String) -> usize {
    if let Some(consumed) = push_named_value(text, out) {
        return consumed;
    }
    let len = text
        .bytes()
        .take_while(|byte| is_run_byte(*byte, context))
        .count();
    let scheme = scheme_start(text, len);
    let parts_end = scheme.unwrap_or(len);
    let mut offset = 0;
    loop {
        let parts = text.get(offset..parts_end).unwrap_or_default();
        let Some((part, _)) = parts.split_once('=') else {
            push_judged(parts, out);
            break;
        };
        push_judged(part, out);
        out.push('=');
        offset += part.len() + 1;
        if let Some(consumed) = push_named_value(text.get(offset..).unwrap_or_default(), out) {
            return offset + consumed;
        }
    }
    if let Some(start) = scheme {
        push_judged(text.get(start..len).unwrap_or_default(), out);
    }
    len
}

/// Where the scheme starts in the run of `len` bytes at the start of `text`, when `://` follows
/// the run: at the first letter of the scheme characters that end the run, if the scheme has
/// at least two characters. A single letter is a drive letter (`C://`), as URL parsers also
/// read it; it is left to the run, and the URL from `://` on is handled all the same.
fn scheme_start(text: &str, len: usize) -> Option<usize> {
    if !text.get(len..)?.starts_with("://") {
        return None;
    }
    // Walking back over the scheme characters that end the run, the last letter seen is the
    // first letter of the scheme.
    let (letter, _) = text
        .as_bytes()
        .get(..len)?
        .iter()
        .enumerate()
        .rev()
        .take_while(|(_, byte)| is_scheme_byte(**byte))
        .filter(|(_, byte)| byte.is_ascii_alphabetic())
        .last()?;
    (len.checked_sub(letter)? >= 2).then_some(letter)
}

/// Whether a run looks like a credential.
///
/// - It starts with a documented credential prefix followed by at least 8 more characters,
///   among them an upper-case letter or a digit (`npm_config_cache` and `hf_hub_download`
///   are identifiers, not tokens); or
/// - it has at least 20 characters, mixes upper and lower case, and its character class
///   (upper, lower, digit) changes at least once every three characters when it has digits,
///   or once every two when it has none: random strings do, while `CamelCase` identifiers
///   such as `Win32_ComputerSystem` change about once a word; or
/// - it has at least 32 letters and digits of a single case, and letters and digits
///   alternate at least once every five characters or at least half of them are digits
///   (hex keys, hashes, base32 and base36 tokens).
///
/// UUIDs and SIDs are identifiers and never count, a Microsoft publisher ID at the end is
/// ignored, and a run that contains [`MASK`] has already been redacted.
#[must_use]
pub fn is_token_shaped(run: &str) -> bool {
    if run.contains(MASK) {
        return false;
    }
    let run = PUBLISHER_SUFFIXES
        .iter()
        .find_map(|suffix| run.strip_suffix(suffix))
        .map_or(run, |stripped| stripped.trim_end_matches('_'));
    let prefixed = TOKEN_PREFIXES.iter().any(|prefix| {
        run.strip_prefix(prefix).is_some_and(|tail| {
            tail.len() >= MIN_PREFIXED_TAIL_LEN
                && tail
                    .bytes()
                    .any(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        })
    });
    if prefixed {
        return true;
    }
    if run.len() < MIN_TOKEN_LEN || is_uuid(run) || is_sid(run) {
        return false;
    }
    let (mut upper, mut lower, mut digits, mut changes) = (0_usize, 0_usize, 0_usize, 0_usize);
    let mut previous = None;
    for byte in run.bytes() {
        let class = if byte.is_ascii_uppercase() {
            upper += 1;
            0
        } else if byte.is_ascii_lowercase() {
            lower += 1;
            1
        } else if byte.is_ascii_digit() {
            digits += 1;
            2
        } else {
            continue;
        };
        if previous.is_some_and(|previous| previous != class) {
            changes += 1;
        }
        previous = Some(class);
    }
    let letters = upper + lower;
    let alphanumerics = letters + digits;
    if letters == 0 {
        return false;
    }
    if upper > 0 && lower > 0 {
        return (digits > 0 && changes * 3 >= alphanumerics) || changes * 2 >= alphanumerics;
    }
    // With a single letter case, every class change is between a letter and a digit, so a run
    // without digits passes neither test.
    alphanumerics >= MIN_SINGLE_CASE_TOKEN_LEN
        && (changes * 5 >= alphanumerics || digits * 2 >= alphanumerics)
}

/// `8-4-4-4-12` hexadecimal digits.
fn is_uuid(run: &str) -> bool {
    run.len() == 36
        && run.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// A security identifier: `S-1-` followed by digits and dashes.
fn is_sid(run: &str) -> bool {
    run.get(..4)
        .is_some_and(|head| head.eq_ignore_ascii_case("S-1-"))
        && run.len() > 4
        && run
            .bytes()
            .skip(4)
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests;
